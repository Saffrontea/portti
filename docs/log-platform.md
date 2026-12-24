# portti log platform

Status: live (2026-12-18), installed by `setup-logs.sh`: logpush on ptgw, ptcp,
dc1, dc2, app1, app2, ptlog, ptq. Verified: every node's logs and syslog
arrive; ptctl's `/api/logs`, `/api/stats`, `/api/query` (also per org) over
ptquery; a pflog block from alice is in `fw` 0.6 s later. Old path removed
(ptctl's `access.log`, ptagent's shipping state deleted).

Two independent parts:

- **collection** (syslogd's job): every node's logs get from where they are
  written to one durable store, unchanged; nothing is interpreted on the way.
- **query** (its own jail): reads the store read-only and answers SQL. It
  keeps nothing of its own, so it can be replaced at any time.

ptctl stores no logs and ptagent ships none: ptctl's log list, statistics and
SQL endpoints ask ptquery.

```
 every node                        ptlog (10.0.0.6)               ptq (10.0.0.7)
 ┌─────────────────────────┐       ┌────────────────────┐        ┌───────────────────────┐
 │ services → /var/log/*.log│ HTTPS │ ptcollect           │ nullfs │ ptquery (GlueSQL)      │
 │ syslogd → udp 127.0.0.1 ├──────►│  POST /v1/ingest   ├───ro──►│  POST /v1/query (SQL) │◄── ptctl
 │ logpush: tail, spool,   │       │  fsync, then 200   │        │  tables + views       │
 │          push           │       │  /var/db/ptlog/raw  │        └───────────────────────┘
 └─────────────────────────┘       └────────────────────┘
```

Code: `ptlog/` (Rust workspace): `store` (wire format, stored envelope,
layout: shared by all three), `apitoken` (API tokens, ptctl's format), `serve` (HTTPS + tokens), `logpush`,
`collector` (ptcollect), `ptquery`. rc scripts in `ptlog/rc/`, setup in
`setup-logs.sh`.

## Why these parts

- Collector and shipper are our own (small) code: the FreeBSD rsyslog
  package has no TLS, RELP or JSON parsing.
- SQL engine: GlueSQL, embedded. DuckDB (pkg 1.06 GiB, CLI 190 MB, ~160 MB
  RSS just to start) and DataFusion (208 crates, ~10 min build with an 850
  MB rustc, 120 MB binary) are too big for the 1 GB VM. GlueSQL: 72 crates,
  ~50 s, 9 MB; a GROUP BY over 200k rows in 7.5 MB RSS.

## Collection

### logpush (every node)

- Config `/usr/local/etc/logpush/config.json`: the collector, a token, the CA,
  log files (`{"source": "ptproxy", "path": "/var/log/ptproxy.log"}`) and a
  syslog listener (`127.0.0.1:5514`).
- FreeBSD's syslogd forwards only over UDP: it forwards to the local logpush
  (`/etc/syslog.d/logpush.conf`: `*.* @127.0.0.1:5514`, `syslogd -s -O
  rfc5424`). Each datagram is appended to a spool file first and shipped
  like any file (16 MiB unsent at most; beyond that new datagrams are
  dropped and counted).
- At least once: the collector answers 200 only once the lines are on disk;
  logpush saves its position (inode, generation and offset) after that.
  A retried batch is dropped by the collector by position. A new generation
  is saved before sending after a rotation or detected truncation, so a
  restart after a lost acknowledgement can retry the same generation.
  The encoded NDJSON batch is limited to the collector's 4 MiB maximum.
- Rotation: the file is kept open; after a rename it is read to its end and
  the switch waits until it has not grown for 3 s (daemon(8) reopens its log
  only on SIGHUP). A file observed to shrink below the acknowledged offset
  is read from 0 in a new generation. A truncate-and-regrow between polls
  can go undetected.
- `"first_start": "end"`: a file already there at the first start (no saved
  position) is sent from its end, not its history.
- Runs as root: daemon(8) creates the services' logs mode 600.

### ptcollect (jail ptlog)

- `POST /v1/ingest?source=<id>`: NDJSON of `{ino, generation, off, end, read_ms, line}`.
  The node is the name of the API token the request carries (role `node`,
  issued on ptlog: `ptcollect token create -role node -name <node>`; the store
  `/var/db/ptcollect/tokens.json` keeps its SHA-384), never a field of the
  request. ptquery's clients likewise (role `client`, `/var/db/ptquery`). The
  tokens are ptctl's kind (`portti-apitoken` here, `internal/apitoken` there):
  `token list|delete|verify` on the host, revocation is immediate.
- Store: `raw/<YYYY-MM-DD>/<HH>/<node>/<source>.jsonl` (UTC, receive time),
  one `{recv_ms, read_ms, ino, generation, off, end, line}` per line (older
  records and saved positions without generation default to 0); positions in
  `raw/.state/<node>/<source>.json`. Hours older than 14 days are removed.
- TLS: certificate from ptctl's root (signed in ptcp from a CSR made in ptlog).

## Query (jail ptq)

`POST /v1/query {"sql": …, "params": […], "from_ms": …, "to_ms": …, "org": …}`
→ `{"labels": […], "rows": [[…]], "truncated": false}` (`SELECT *`: rows
are objects). The range is by receive time (default: the last hour); only
the hours in it are read. `$1`, `$2`… bind `params`.

| table | from | rows |
|---|---|---|
| `access` | `ptproxy` | access records (LOGGING.md) + `node`, `recv_ms`, `judged`, `view` |
| `events` | `ptproxy` | `type: event` records |
| `fw` | `ptagent-fw` | firewall records (ptagent, from pflog) |
| `syslog` | `syslog` | parsed RFC 5424 / BSD messages: `facility`, `severity`, `hostname`, `app`, `procid`, `msgid`, `sd`, `msg` |
| `lines` | all | every stored line: `node`, `source`, `line`, `recv_ms`, `read_ms` |

- `node` and `recv_ms` come from the collector and win over a field of the
  same name.
- The verdict views of LOGGING.md are computed here: `view['origin_fault']`
  etc. (`proxy_fault`, `origin_fault`, `enforced`, `client_abandoned`,
  `client_broken`, `user_impact`); `judged` says whether a record stands for
  an outcome at all.
- Read-only (the store refuses every change); one statement per query;
  limits: 7 days of range, 2M rows scanned, 20 s, 10k rows returned, 2
  queries at a time (others wait up to 5 s).
- With `org`, only that org's records exist; `lines` and `syslog` (the
  gateway's own logs, no org) are an error.

Examples:

```sql
SELECT host, COUNT(*) FROM access WHERE kind = 'request' GROUP BY host ORDER BY COUNT(*) DESC LIMIT 10
SELECT recv_ms, host, origin['connect'] FROM access WHERE view['origin_fault'] = TRUE
SELECT node, app, msg FROM syslog WHERE severity = 'err'
SELECT node, source, line FROM lines WHERE line LIKE '%panic%'
```

Known: an index into a null part is an error, not NULL (`origin['connect']`
fails on `conn` records, whose `origin` is null; `client` is null on
`upstream` records): narrow by `kind` first (`WHERE kind = 'request'`).
`user` unquoted is the SQL function `USER`: write the column as
`"user"`. GlueSQL 0.21 silently ignores `ORDER BY` on an aggregate's alias
(`ORDER BY n` after `COUNT(*) AS n`); `ORDER BY COUNT(*)` works. Every query
reads and parses its hours again (no index): fine at the lab's ~1.5 MB/hour.

## ptctl and ptorg

| API | who | |
|---|---|---|
| ptctl `GET /api/logs?type=&kind=&view=&action=&q=&limit=&from_ms=&to_ms=&org=` | operator | ptctl builds the SQL (bound parameters) |
| ptctl `GET /api/stats?from_ms=&to_ms=` | operator | default: the last hour |
| ptctl `POST /api/query` `{sql, params, from_ms, to_ms, org}` | operator | SQL as is |
| ptorg `GET /api/orgs/{org}/logs?type=access\|fw&decision=&q=&from_ms=&to_ms=&limit=` | org admin (org console) | the org's records only, each rebuilt from a whitelist (docs/org-plane.md); no SQL; at most 24 h, 200 records, 30 queries a minute per org |

ptorg has a ptquery client token of its own (`ptorg`); ptquery scopes its queries
by org.

Flags: `-ptquery-url https://10.0.0.7:6515`, `-ptquery-token-file
/usr/local/etc/ptctl/ptquery.token`; ptquery's certificate must chain to ptctl's
own root.

## Not covered

- Clients (alice, carol: portti-agent, portti-netd): they reach only the gateway;
  their logs need a path through it.
- No newsyslog rotation is configured for the portti services' logs (as before).
- Server certificates are issued for a year and not renewed automatically.
