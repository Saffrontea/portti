# ptctl and ptagent (control plane)

## Policy distribution

Go, stdlib only (`ptctl/`).

```
ptcp: ptctl :8080  <-- GET /api/policy (ETag, X-Portti-Applied) --  ptgw: ptagent --rename--> policy.json --> ptproxy
         --SQL--> ptq: ptquery (logs: [log-platform.md](log-platform.md))
```

- `internal/policy`: same schema/matching as the Rust side, strict (unknown keys rejected).
- ptctl (`ptcp`): versioned policy (`/var/db/ptctl/policy.json`, `history/vN.json`), version auto-incremented,
  `If-Match` for concurrent edits (412). Keeps no logs: its log list, stats and SQL ask ptquery.
- ptagent (`ptgw`): polls every 2s, only writes the file if bytes differ, never writes an invalid policy;
  ships no logs (logpush does).
- tokens: `ptcp:/usr/local/etc/ptctl/{admin,agent}.token` (agent copy at `ptgw:/usr/local/etc/ptagent/token`).

| API | token | |
|---|---|---|
| `GET /api/policy` | agent/admin | ETag `"N"`, 304 on `If-None-Match` |
| `PUT /api/policy` | admin | body without version; `If-Match: "N"` optional |
| `GET /api/policy/history[/N]` | admin | |
| `GET /api/policy/test?host=&path=&method=&header=n:v` | admin | which rule decides (repeat `header=`) |
| `GET /api/logs?limit=&action=&q=&type=&kind=&view=&from_ms=&to_ms=` | admin | newest first (by receive time); `type=all` incl. events; default the last hour |
| `GET /api/stats` | admin | over the last hour (or `from_ms`/`to_ms`) |
| `POST /api/query` `{sql, params, from_ms, to_ms, org}` | admin | SQL over the logs (ptquery) |
| `GET /api/agents` | admin | |

## L3/L4 firewall (pf anchor `portti/fw`, `ptctl/internal/fw`, `cmd/ptagent/fw.go`)

Set up by `setup-firewall.sh`: ptgw `gateway_enable=YES`, `ifconfig_pflog0=up`; host devfs ruleset
`devfsrules_ptgw=10` (vnet + `bpf*`, used by ptgw for tcpdump) and `kld_list+=pflog`. Restarts the ptgw jail.

ptgw pf.conf order: NAT corp → 10.0.0.2 · rdr web → ptproxy · `quick` pass for ptgw's DNS/3128/ICMP ·
`quick` block corp → internal nets (`pf:internal`) · `anchor "portti/fw"` · fallback block (`pf:fallback`).

```json
"firewall": {"default": "block", "rules": [
  {"name": "eng-ssh-github", "action": "allow", "proto": "tcp", "dst": ["github.com"], "ports": [22], "groups": ["eng"]},
  {"name": "dns-quad8", "action": "allow", "proto": "udp", "dst": ["8.8.8.8"], "ports": [53]},
  {"name": "ping-out", "action": "allow", "proto": "icmp", "dst": ["any"]}]}
```

- First match wins; absent `firewall` = default block (what ptgw did before it forwarded).
- `proto`: tcp/udp (with optional `ports`), icmp, any. `dst`: `any`, IPv4/CIDR, or host name.
- `users`/`groups` → source IP table from `devices`; a rule with no matching device is skipped (commented).
- ptagent compiles to anchor text (tables `<rN_src>`, `<rN_dst>`) and loads it with `pfctl -a portti/fw -f -`
  (atomic). Failed loads are retried; host-name tables are reloaded every 5 min (pfctl resolves at load).
  Agent reports `fw_applied_version` / `fw_error` (shown in the UI's Agents table).
- Logs: anchor rules carry `log`; ptagent runs `tcpdump -n -e -tt -i pflog0` and writes `{"type":"fw", ...}`
  to `/var/log/ptagent-fw.log` (logpush ships it; ptquery table `fw`)
  lines (first packet of each state; blocked SYN retries show up each time). tcpdump prints only the last
  anchor component (`rule 7.fw.2/0`); main-ruleset rules are named from their `label` via `pfctl -sr` order.
  UI: Access log → type "firewall".

## CA (for TLS inspection)

- Root: created by ptctl on first start, `ptcp:/var/db/ptctl/ca/root.{key,pem}` (ECDSA P-256, 10y, pathlen 1).
  The root key never leaves ptcp. Issued certs are kept in `ca/issued/`.
- Gateway CA: ptagent generates the key inside ptgw and sends only a CSR. ptctl ignores the CSR subject and issues
  `CN=portti Gateway CA <agent-id>`, 30 days, `CA:TRUE, pathlen:0`, EKU serverAuth only.
- Bundle: `ptgw:/usr/local/etc/ptproxy/tls/gateway.pem` (`root:ptsign 0640`: ptproxy's signer only) = intermediate + root + key in one file,
  replaced atomically. Checked every 60s; renewed (new key) when < 1/3 lifetime left or the root changed.
- Client trust ("MDM"): `ssh $LAB_HOST $LAB_SUDO sh /usr/local/jails/containers/build/root/src/lab/trust-portti-root.sh alice` → `/usr/local/share/certs/portti-root.pem` + `certctl rehash`.

| API | token | |
|---|---|---|
| `GET /api/ca/root.pem` | none | public |
| `POST /api/ca/intermediate` | agent | PEM CSR in, PEM cert out |
| `GET /api/ca/issued` | admin | |

