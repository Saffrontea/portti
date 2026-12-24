# ptproxy access logging: design

Status: implemented (2026-12-16): ptproxy `src/access.rs` writes these
records, ptctl `cmd/ptctl/views.go` derives the views; the old one-line format
is gone. See [Implementation notes](#implementation-notes).

## Why

A proxy sits between two parties and is a party itself. Each of the three ends
on its own terms: the client may cancel, the proxy may refuse or cut, the
origin may fail or never be reached. Before this design one access line carried `action`,
`status` and a free-text `error`, and that `error` mixed all three:
"unregistered device" (a decision), "upstream body: …" (the origin),
"response exceeded max_bytes" (enforcement), "client TLS handshake: …" (the
client or its trust store).

Whether an exchange "succeeded" is not a property of the exchange. It depends
on who asks:

- the operator of ptproxy: did *ptproxy* do its job?
- the user: did I get what I asked for?
- security / audit: was the policy enforced?

A client cancelling a stream is normal for a video player and fatal for a
download. An origin's 503 is a failure for the user and fine for ptproxy. A
block is a success for audit and a refusal for the user. So the log records
**facts, attributed to a party**, and leaves verdicts to documented rules on the
reader's side (ptctl), see [Views](#views).

## Principles

1. **Per party, not per line.** Each record has a `client`, a `proxy` and an
   `origin` part. Each says what that party did and how its side ended.
2. **Facts, not verdicts.** No `success` field and no `error` field. Free text
   only in `message`, for people; nothing should parse it.
3. **Observed, not inferred.** A field says what ptproxy saw. Where ptproxy cannot
   know something (whether the client received the bytes, why a relayed QUIC
   flow ended), the vocabulary says so (`written`, `idle`), instead of guessing.
4. **Who ended it.** `ended_by` names the party whose action ended the
   exchange first. Everything after that is a consequence.
5. **One record per unit, correlated by id.** Requests point to their
   connection and to the upstream connection they used.
6. **Everything is logged.** Every connection, flow, request and upstream
   connection gets its record; filtering is the reader's business.
7. **Unknown is unknown.** A value ptproxy did not observe is `null`, never a
   plausible default (no `status: 200` for a tunnel whose contents were not
   seen).

## Units

| kind | one per | written | examples |
|---|---|---|---|
| `conn` | client connection that carries requests | when it closes | inspected TLS or QUIC connection, keep-alive plain HTTP, explicit-proxy connection; also one that never got to a request (handshake failed, ClientHello timeout) |
| `request` | HTTP exchange ptproxy can see | when its response ends (or fails) | plain HTTP; every request inside inspected TLS (h1/h2) or QUIC (h3); portal pages |
| `flow` | connection or QUIC flow ptproxy does not look into: relayed or refused | see below | TLS bypass, CONNECT bypass (inside its `conn`), QUIC bypass relay; blocked bypass TLS, refused CONNECT, QUIC dropped (fallback, block, login needed) |
| `upstream` | connection ptproxy opens (or tries to open) to an origin | when it closes or fails | each h2/h1/h3 connection to an origin, each failed attempt (h3 that timed out before TCP was used, a dial the broker refused) |

- Every connection is logged (one `conn` line per connection, also when it
  served requests): handshake failures live there, not in a fake request.
- `flow`: a relayed flow writes `phase: "open"` right after the decision (so
  the log is not 60 s late for QUIC) and `phase: "close"` with the outcome and
  byte counts, both with the same `id`. A refused flow is decided and finished
  at once: one record, `phase: "refused"`. Counting flows = counting `open` +
  `refused`. This replaces today's `quic_flow_end` event.
- `upstream`: retries and fallbacks are upstream connections, not part of a
  request. A request names the one it was sent on (`origin.conn`); an h3
  attempt that failed before TCP was used is its own `upstream` record with
  its failure, and the request simply shows `origin.proto: "h2"`.

## Record

Two layers: a **flat summary** at the top level (what most readers and
simple tools need: grep, `jq -c` one-liners, ptctl's tables) and **nested
detail** per party. The summary repeats a few detail values; the detail is
authoritative.

```jsonc
{
  // ---- summary (flat) ----
  "type": "access",
  "kind": "request",                 // conn | request | flow | upstream
  "phase": null,                     // flow only: open | close | refused
  "id": "01JF6Z…",                   // time-ordered, unique per record (flow: shared by open/close)
  "conn": "01JF6Y…",                 // request, CONNECT flow: its client conn; upstream: the conn it was opened for; else null
  "ts_ms": 0, "duration_ms": 0,
  "mode": "transparent",             // explicit | transparent | portal
  "org": "o1a2b3c4d5e6f",            // the org the connection belongs to (id; null = none)
  "user": "alice", "client_addr": "10.2.0.3",
  "host": "storage.googleapis.com", "path": "/…/s5.mp4",
  "decision": "allow",               // = proxy.decision
  "status": 200,                     // see Status
  "ended_by": "client",              // client | proxy | origin | none (= ran to completion)
  "bytes_up": 0, "bytes_down": 178400,   // client-side bytes in / out

  // ---- detail (nested) ----

  "client": {
    "addr": "10.2.0.3", "channel": "wg", "org": "o1a2b3c4d5e6f",
    "user": "alice", "user_id": "u0123456789ab", "level": "device",   // user: name (unique only within its org); user_id: stable
    "proto": "h3",                   // h1 | h2 | h3 | tls | quic | tcp
    "tls": "1.3",                    // client-facing TLS version, if any
    "group": 4588,                   // client-facing key exchange group, IANA codepoint (match on this), when ptproxy
                                     //   terminated the TLS / QUIC (inspected, portal); null otherwise
    "group_name": "X25519MLKEM768",  // its IANA name, for people (null for a codepoint nbtls does not list)
    "key_shares": [4588, 29],        // groups the ClientHello carried key shares for, in order, GREASE left out: what the
                                     //   client tried first (post-quantum or not), inspected or bypassed alike; null when
                                     //   ptproxy did not read a ClientHello (plain HTTP, explicit CONNECT bypass) or it had
                                     //   no key_share (no TLS 1.3)
    "sni": true,                     // whether that ClientHello named a server; null where none was read. false on
                                     //   transparent TLS/QUIC to inspect: the leaf was for the destination IP (a client
                                     //   that left SNI out but checks a name fails its handshake; bypass the IP to exempt it)
    "method": "GET", "host": "storage.googleapis.com", "path": "/…/s5.mp4",
    "request_body": "complete",      // none | complete | partial
    "end": "cancel",                 // see End values
    "code": "H3_REQUEST_CANCELLED",  // protocol code with the end, when there is one
    "bytes_in": 0,                   // request body bytes received from the client
    "bytes_out": 178400              // response bytes written towards the client (not: received by it)
  },

  "proxy": {
    "decision": "allow",             // allow | block | warn | auth | portal | fallback
    "rule": "default", "policy_version": 112,
    "categories": ["news"],          // the host's URL categories (ids; those held here), or null
    "catdb": "6e6c40503e001282",     // category database version held, or null
    "warn": null,                    // warn rules: shown | continued | accepted | rejected | unshowable, or null
    "tls": "inspected",              // inspected | bypass | portal | none
    "response": "origin",            // origin | local (block page, portal redirect, 502 page, …)
    "cut": null,                     // cap | internal | shutdown | null
    "middleware": null,              // the middleware that answered instead of the origin (response: local), or null
    "upgrade": null,                 // "websocket": the request switched protocols (101); the record is written when the
                                     //   tunnel ends, bytes_in/bytes_out = what went each way through it
    "dlp": null,                     // request-body DLP, when a dlp rule applied: {rules, action: block|monitor, findings:
                                     //   [{detector, count}], scanned, released (bytes handed on towards the origin: it got
                                     //   at most these), complete, undecoded, unavailable} — never the matched text
                                     //   (an h1 upstream a DLP block closed: its `upstream` record says end cancel, ended_by proxy)
    "message": null                  // free text for people; never parsed
  },

  "origin": {
    "host": "storage.googleapis.com", "port": 443,
    "conn": "u-91a2",                // the upstream record this request went over
    "connect": "reused",             // see Connect values
    "proto": "h3", "tls": "1.3", "ktls": "off",
    "group": 4588, "group_name": "X25519MLKEM768",   // upstream key exchange group (as for the client), null when unknown
    "status": 200,
    "end": "complete",               // see End values
    "code": null,
    "bytes_out": 0,                  // request body bytes sent to the origin (through DLP: proxy.dlp.released)
    "bytes_in": 178400               // response bytes read from the origin
  }
}
```

`upstream` records carry `origin` (and `proxy.message`), no `client`.

### Status

`status` is what ptproxy sent to the client, as nginx logs it:

- the status line that went out, also when the body was then cut (a streamed
  response cut by `max_bytes` or by an origin reset stays `200`; `ended_by`
  and the `end` values say it was cut);
- `499` when the client went away before any status line was sent (nginx's
  "client closed request");
- `null` when ptproxy cannot know: flows (relayed TLS/QUIC, contents unseen),
  connections. Never a stand-in such as `200` for a tunnel.

The origin's own status is `origin.status` (it differs from `status` when a
response rule replaced the response).


### End values

Same vocabulary for `client.end` and `origin.end`; the protocol signal behind
each is in the table below.

| end | meaning |
|---|---|
| `complete` | that side's part finished normally (whole response written / read) |
| `cancel` | that side abandoned the exchange on purpose (h2 `RST_STREAM(CANCEL)`, h3 `H3_REQUEST_CANCELLED`) |
| `closed` | that side closed its connection before the exchange finished (FIN, `GOAWAY`, `CONNECTION_CLOSE` with no error) |
| `reset` | aborted with an error signal (TCP RST, stream/connection error code other than cancel) |
| `timeout` | nothing from that side for longer than allowed (header timeout, QUIC idle timeout, read timeout) |
| `idle` | went quiet and was let go: a relayed QUIC flow (ptproxy cannot see how it really ended), or a client connection whose keep-alive / idle timeout ran out after it had served requests (not a failure, unlike `timeout`) |
| `error` | a protocol violation by that side (malformed request, bad frame) |
| `not_reached` | the exchange ended before this side was involved (origin not contacted; client never sent a request) |

| signal | h1 | h2 | h3 | TCP flow | QUIC flow |
|---|---|---|---|---|---|
| finished | body end | `END_STREAM` | FIN | FIN both ways | — |
| cancel | — (h1 has none; shows as `closed`) | `RST_STREAM(CANCEL)` | `STOP_SENDING`/`RESET_STREAM` `H3_REQUEST_CANCELLED` | — | — |
| closed | EOF | `GOAWAY`, conn closed | `CONNECTION_CLOSE(NO_ERROR)` | FIN first | — |
| reset | RST | other `RST_STREAM` code | other stream/conn code | RST | — |
| timeout | header/read timeout | ping/idle | idle timeout | — | — |
| idle | — | — | — | — | no datagram for 60 s |

`code` carries the protocol's own name (`CANCEL`, `H3_REQUEST_CANCELLED`,
`H3_INTERNAL_ERROR`, `ECONNRESET`, TLS alert names) so a reader can tell an
intended cancel from a broken client.

### Connect values (`origin.connect`)

| value | meaning | whose |
|---|---|---|
| `ok` / `reused` | new / existing upstream connection | — |
| `internal` | ptproxy could not ask for or set up the connection (broker gone, socket setup) | **proxy** |
| `not_attempted` | decision or local response, origin not needed | proxy (by design) |
| `denied` | broker floor refused (private address, port) | proxy (by design) |
| `dns` | name did not resolve | **proxy**: resolution is the gateway's job, with its resolver (which can fail on its own, e.g. DNSSEC validation) |
| `refused` / `unreachable` / `timeout` | TCP or QUIC could not be established | origin / network |
| `tls_verify` | origin certificate did not verify | origin (or interception upstream) |
| `tls` | other TLS/QUIC handshake failure | origin |

A failed h3 attempt followed by TCP is two `upstream` records (the failed one,
then the one used); the request refers to the second.

## Scenarios

What the record says, and how each reader judges it. *proxy ok* = ptproxy did
its job; *user* = did the user get what they asked; *policy* = was it
enforced.

| # | situation | client.end | proxy | origin | ended_by | proxy ok | user | policy |
|---|---|---|---|---|---|---|---|---|
| 1 | normal request | complete | allow | ok/reused, complete, 200 | none | yes | yes | yes |
| 2 | origin returns 503 | complete | allow | complete, 503 | none | yes | **no** | yes |
| 3 | blocked by rule | complete | block, local | not_attempted | proxy | yes | refused (intended) | yes |
| 4 | login needed, portal redirect | complete | auth, local | not_attempted | proxy | yes | redirected | yes |
| 5 | response over `max_bytes`, known length | complete | block, local, cut=cap | complete (head only) | proxy | yes | refused | yes |
| 6 | response over `max_bytes`, streamed | reset (by proxy) | allow→block, cut=cap | cancel (by proxy) | proxy | yes | refused midway | yes |
| 7 | player abandons a segment (ABR) | cancel `H3_REQUEST_CANCELLED` | allow | cancel (by proxy) or complete | client | yes | yes (intended) | yes |
| 8 | small response cancelled after it was written | complete | allow | complete | none | yes | yes | yes |
| 9 | browser navigates away mid-download | cancel / closed | allow | cancel (by proxy) | client | yes | unknown | yes |
| 10 | client's connection dies (Wi-Fi) | timeout / reset | allow | cancel (by proxy) | client | yes | **no** | yes |
| 11 | origin unreachable | complete (got 502) | allow, local 502 | timeout / refused | origin | yes | **no** | yes |
| 12 | name does not resolve | complete (got 502) | allow, local 502 | dns | proxy | **no** | **no** | yes |
| 13 | origin certificate invalid | complete (got 502) | allow, local 502 | tls_verify | origin | yes | **no** | yes |
| 14 | origin resets mid-body | reset (by proxy) | allow | reset | origin | yes | **no** | yes |
| 15 | h3 to origin fails, TCP works | complete | allow | new (h2), complete; plus an `upstream` record of the failed h3 | none | yes | yes (slower) | yes |
| 16 | ptproxy cannot mint a leaf / internal error | reset or local 5xx | cut=internal | not_attempted | proxy | **no** | **no** | fail-closed |
| 17 | client rejects our certificate (CA not trusted) | conn: error, code = TLS alert | inspected | not_reached | client | yes (deployment issue) | **no** | yes |
| 18 | QUIC dropped for fallback (inspect over TCP) | `flow` refused | fallback | not_reached | proxy | yes | yes (via TCP) | yes |
| 19 | QUIC bypass relay, flow ends | idle (`flow` close, status null) | allow, bypass | idle | none | yes | unknown | yes |
| 20 | TCP bypass flow, client closes first | closed (FIN) | allow, bypass | complete | client | yes | unknown | yes |
| 21 | malformed request | error | local 400 | not_attempted | client | yes | **no** | yes |
| 22 | ptproxy shutting down | reset / closed | cut=shutdown | cancel | proxy | yes (planned) | **no** | yes |

Rows 7–10 are the reason for this design: same "the client stopped" fact,
different meaning, told apart only by `code` and by what the reader cares
about.

## Views

Verdicts belong to the reader. ptctl derives them with these rules (to be
implemented there, not in ptproxy):

| view | rule | use |
|---|---|---|
| **proxy fault** | `proxy.cut == "internal"`, `origin.connect == "dns"`, or `conn` failed for a reason on ptproxy's side (no CA, socket errors) | alert |
| **origin / network fault** | `origin.connect ∈ {refused, unreachable, timeout, tls_verify, tls}`, or `origin.end ∈ {reset, timeout}`, or `origin.status ≥ 500` | statistics per host |
| **enforced** | `proxy.decision ∈ {block, auth}` or `proxy.cut == "cap"` | audit, statistics |
| **client abandoned** | `ended_by == "client"` and `client.end ∈ {cancel, closed}` | statistics only (normal for players, prefetch) |
| **client broken** | `client.end ∈ {error, reset}` with a non-cancel `code`, or `conn` TLS alert from the client | per client / device (e.g. CA missing) |
| **user impact** | origin/network fault, proxy fault, or `client.end == timeout` | dashboards |

## What ptproxy can and cannot observe

- `bytes_out` is what was written into the transport (kernel / QUIC send
  buffer), not what the peer received. A small response is fully written
  before a cancel can arrive (scenario 8): that is recorded as complete, which
  is true from ptproxy's side.
- QUIC bypass relays see only datagrams: no stream, no close (`idle`).
- hyper (h1/h2 server side) does not hand the client's `RST_STREAM` code to
  the service: the response body is just dropped. ptproxy can tell "the client
  stopped reading before the end" but, for h2, not always the code.
  h3 (h3 crate) reports stream errors with their code.
- TCP flows today use `copy_bidirectional`, which returns one error and no
  byte counts on failure, and not which side closed first. Needs a small
  relay of its own (two directions, each recording its end).

## Decisions (first review)

- **Shape:** nested detail, with a flat summary at the top level.
- **Volume:** everything is logged (every `conn`, `flow`, `request`, `upstream`).
- **Refusals:** per flow (`flow`, `phase: "refused"`).
- **DNS failures:** the proxy's (`origin.connect: "dns"`, proxy-fault view).
- **Retries / fallbacks:** as `upstream` connection records, not inside the
  request.
- **Status:** unknown stays `null`; cut or abandoned responses as nginx logs
  them (status sent; `499` if the client left before one was sent).
  *To confirm:* this reading of "the same as nginx".

- **Ids:** time-ordered (ULID-like: ms timestamp + random), so they sort and
  merge across gateways and restarts; a pid only means something while the
  process lives.
- **Explicit proxy:** the client's connection to the proxy is a `conn` like any
  other (it carries the CONNECT and possibly plain requests). A CONNECT that is
  bypassed or refused is a `flow` naming that `conn`; one that is inspected
  carries `request`s naming the same `conn`.

## Implementation notes

As built (step 1), where it is more precise than the above:

- **Which connections get an `upstream` record:** the origin connections of
  inspected client connections (shared by their requests, h2/h3 multiplexed,
  h1 pooled), and every failed attempt there (a failed h3 is followed by the
  TCP record). A flow and a plain-HTTP request own their single origin
  connection: it is described in their `origin` part, with no record of its
  own.
- `conn` records carry `requests` (how many exchanges they carried) and the
  totals of their requests' bytes.
- The old format's `client` (the address) is `client_addr`: `client` is the
  client's part. Its other flat fields (`action`, `error`, `method`, `port`,
  `rule`, `policy_version`, `tls`, `http`, `upstream_*`, `ktls`, `level`,
  `channel`) are gone; their values are in the parts. The `quic_flow_end`
  and `upstream_h3_failed` events are gone too (a flow `close` and an
  `upstream` record).
- A connection that fails for a reason ptproxy itself names as the client's
  (handshake, malformed request, ClientHello…) gets that `client.end`; one
  that fails with neither the client's nor the origin's side explaining it
  gets `proxy.cut: "internal"` (no `/dev/pf`, no gateway CA, broker, natlook).
- `status` of an explicit CONNECT flow is the CONNECT's own answer (`200`,
  `403`, `407`), which really was sent. Transparent flows have none.
- `client.code` is what the protocol said, as is: a QUIC client closing with
  application code 0 (not `H3_NO_ERROR`) reads `reset`, `0x0`.
- Not yet observed: `bytes_down` of ptproxy's own plain-HTTP replies (block
  page, redirect) is 0; the end of a plain-HTTP / explicit client connection
  after its exchange is `null`; h2 `RST_STREAM` codes (hyper), as noted above.

ptctl:

- statistics count `request` records and flows once (`open` or `refused`):
  `by_decision`; `views` counts each view over the records that are judged
  (requests, flows that closed or were refused, connections), plus
  `top_origin_fault_hosts`;
- `/api/logs` lists requests and flows by default; `kind=all` or
  `kind=conn|request|flow|upstream` for the rest; `view=<name>` for one view
  (`proxy_fault`, `origin_fault`, `enforced`, `client_abandoned`,
  `client_broken`, `user_impact`); `action=` filters on `decision`;
- `client_abandoned` is judged on exchanges and flows only: a client closing
  its connection is how connections end. `client_broken` needs
  `ended_by: client` (a reset we caused is not the client's).
- Older records (one line per connection, `action`) are still read: their
  `action` is their decision; no view applies to them.

## Migration (done, 2026-12-16)

1. New fields next to the old ones; ptctl reads either.
2. ptctl views from the new fields.
3. Old fields dropped.
