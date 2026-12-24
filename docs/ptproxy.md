# ptproxy (data plane)

## Policy, logs, service

Explicit proxy on `10.1.0.1:3128` (HTTP absolute-form + CONNECT). Plain HTTP is forced to
one request per connection (`Connection: close`) so keep-alive can't reach a second host unchecked.
After the front end's policy decision, plain HTTP runs on hyper through the same per-request code as
inspected TLS (`inspect::serve_plain`): same middlewares, response rules and records.

- policy: `ptgw:/usr/local/etc/ptproxy/policy.json` — first matching rule wins, else `default`.
  Patterns `example.com` / `*.example.com` (subdomains only) / `*`. Polled every 2s; a broken
  file is rejected and the previous policy kept.
  A rule matches on `hosts` plus optional request-detail axes: `paths`, `methods`
  (`["GET","POST"]`, case-insensitive), `request_headers` (lower-cased name → value
  pattern: `*substr*` / `prefix*` / `*suffix` / exact, ASCII case-insensitive; `""` or
  `*` = present with any value); all specified header conditions must match (AND). A header's
  every field line counts, and every element of a comma list in one (origins see all lines and may
  read them as one list): a harmless value placed first hides nothing.
  At connection level (CONNECT / SNI: explicit and transparent alike; a CONNECT's own
  method and headers are not the requests inside) these axes are not visible: such a rule
  may apply inside, so evaluation goes on and, if the outcomes left open differ, the most
  restrictive one is returned with `inner` — inspected: decided per request; not inspected:
  that outcome stands (a path/header block on a bypassed host blocks the flow). An `allow`
  with invisible conditions never grants anything at connection level.
  TLS SNI names are normalized like every other name (lower case, no trailing dot).
- `response_rules`: a second, response-phase list evaluated after the upstream response head
  arrives — only where the response is visible (plain HTTP and inspected TLS; never on
  bypass/tunnel). First match wins, else pass. Scope is `hosts` + optional
  `paths`/`users`/`groups`; conditions are `content_types` (`application/zip`, `application/*`,
  `*`/`*/*`, matched against `Content-Type` sans parameters), `status` (`"403"` or a class
  `"5xx"`), and `max_bytes` (body size cap). `block` sends a 403 page while the head is still
  unsent (incl. a `Content-Length` over `max_bytes`); a `max_bytes` cap on a streamed body with
  no `Content-Length` truncates the connection mid-flight and logs `action: block`. An `allow`
  response rule is a whitelist that exempts later rules.
- log: `ptgw:/var/log/ptproxy.log`, one JSON line per connection (`type: access`) or event (`type: event`).
- service: `ptgw:/usr/local/etc/rc.d/ptproxy` (`daemon -f`; without `-f` it holds the caller's stdio and ssh hangs).

## Transparent mode (pf)

Set up by `setup-transparent.sh` (pf + local_unbound in ptgw, alice routed via ptgw).

- `ptgw:/etc/pf.conf` (`lab/jails/ptgw/etc/pf.conf`): `rdr` corp TCP 80/443 to `10.1.0.1:3129`; corp may only reach
  ptgw's 53 (DNS), 3128 (explicit), ICMP. ptgw still does not forward, so nothing else leaves corp.
- DNS for corp: base `local_unbound` in ptgw on 10.1.0.1 (`/var/unbound/conf.d/portti.conf`).
- alice: `defaultrouter=10.1.0.1`, `nameserver 10.1.0.1`. No proxy settings needed.
- ptproxy finds the original destination with `ioctl(/dev/pf, DIOCNATLOOK)` (`src/natlook.rs`; layout checked
  against `<net/pfvar.h>`: 76 bytes, `0xc04c4417`, `PF_OUT=2`).
- Policy uses the Host header / TLS SNI, and ptproxy connects to **that name** (resolved on ptgw), not to the IP
  the client chose — so "allowed SNI + blocked IP" does not work.
- Identity: see "Identity, login portal & ptauth" below (channels, devices, portal sessions).
- Blocked HTTPS is a closed connection (no page until TLS inspection).

## Capsicum / privilege separation (`src/sandbox.rs`, `src/broker.rs`)

```
root: open the TLS dir
 └ fork ─ signer (child, uid ptsign, no ptrace / core, cap_enter): the only holder of the gateway CA key
root: open /dev/pf, bind 3128/3129, open policy dir
 └ fork ─ broker (parent, uid ptproxy): resolve + connect, pass socket back via SCM_RIGHTS
 │        floor: ports 80/443 only, public addresses only (no 10/8, 192.168/16, loopback, ...)
 └─────── worker (child, uid ptproxy, cap_enter): all request handling; leaves from the signer
```

- Signer (`src/signer.rs`, `--signer-user`, default `ptsign`; required with `--user`, and never the same uid or
  group): the worker parses everything clients and origins send, so it never holds the CA key. It registers its
  one leaf public key at start and then asks, per host, for a leaf; the signer builds the certificate itself (one
  DNS name or IP, no wildcard, serverAuth, ≤ 7 days and never past the CA, for the registered key only) and logs
  each one (`{"event":"leaf_issued","host":..,"serial":..}`). A worker taken over gets leaves for names of its
  choice while it runs, never the key.

| worker fd | rights (`procstat fds -C`) |
|---|---|
| 0 /dev/null | `fs` |
| 1, 2 (log pipe) | `wr,fs` |
| 3 policy dir | `rd,se,fs,lo` — policy is re-read with `openat(2)` |
| 4 /dev/pf | `io`, ioctls limited to `DIOCNATLOOK` |
| listeners / accepted sockets | not narrowed (capability mode already forbids bind/connect) |

The worker holds no TLS directory and no CA key. The signer keeps only:

| signer fd | rights |
|---|---|
| 0, 1, 2 | as the worker's |
| TLS dir | `rd,se,fs,lo` — `gateway.pem` is re-read with `openat(2)` |
| pair with the worker | `rd,wr` |

Startup event `sandboxed` shows `capability_mode: true` and `open("/etc/passwd")` → `ECAPMODE`; the signer's
`signer_started` shows its `capability_mode` and uid. If the signer dies the worker exits (`signer_gone`); if the
worker dies the signer exits with it.
If the broker dies the worker exits (`broker_gone`); if the worker dies the broker exits (`worker_exited`).
Note: on the host, `ps` shows uid 1001 under whatever name the host gives that uid; inside ptgw it is `ptproxy`.

## TLS inspection (`src/tls.rs`, `src/inspect.rs`, base OpenSSL via `openssl`/`tokio-openssl`)

Policy:

```json
"tls_inspection": {"default": "inspect", "inspect": [], "bypass": ["github.com", "*.github.com"]},
"rules": [{"name": "no-advisories", "action": "block", "hosts": ["www.freebsd.org"], "paths": ["/security/advisories*"]}]
```

- Mode: `bypass` list wins, then `inspect` list, then `default` (absent = `bypass`, i.e. nothing decrypted).
- `paths`: `/exact` or `/prefix*`, query ignored. Path rules apply where the path is visible
  (plain HTTP, inspected TLS); at CONNECT/SNI level see `inner` above (inspect, else the strictest outcome).
  Requests are compared, and sent to the origin, in one canonical form: `%XX` of unreserved characters
  decoded, other escapes in upper case, non-ASCII escaped, `//` merged, `.`/`..` resolved (so `//a/`, `/%61/`,
  `/x/../a/` are all `/a/`). Paths origins read in different ways are refused with 400 (`rule: bad-path`):
  `%2F`, `%5C`, `%00`, a raw `\`, control bytes, a bad `%`. Patterns are stored canonical; one with `//` or a
  whole `.`/`..` segment is a policy error. Not covered: origins that ignore case or strip `;params`.
- Flow (inside the Capsicum worker): mint leaf for the SNI/CONNECT host (signed by the gateway CA, 7 days max,
  cached 24h, one shared P-256 key) → TLS accept (ALPN `http/1.1` only) → read one request → policy with path →
  broker connect → TLS to origin, verified against `/etc/ssl/certs` (loaded before `cap_enter`) → relay
  with `Connection: close` (one request per connection, each one logged).
- Upstream connections per client connection: an h2 (or h3) origin gets one, shared by all requests; an
  HTTP/1.1 origin one per request in flight, opened in parallel (only the first connect, which finds the
  origin's protocol, makes the others wait), at most 8 requests at once (the rest wait for one to finish), and
  up to 8 idle ones kept for reuse. So an h2 client's streams reach an h1 origin in parallel, never through an
  unbounded number of connections.
- WebSocket (HTTP/1.1 `Upgrade: websocket`, inspected TLS and plain HTTP): the handshake is decided like any
  request (host, path, headers, method, response rules on the 101), sent to the origin over an HTTP/1.1
  connection of its own (ALPN `http/1.1`, never pooled) with `Upgrade`/`Connection` kept, and after the 101 both
  sides are joined until either ends. Where DLP rules apply (every rule in scope, whatever its `methods`: a
  message is data going upstream like a body; an `allow` with `methods` exempts no message), each message the
  client sends is scanned (`src/ws.rs`): frames parsed and unmasked, one scanner per message, what it releases
  sent on as fragments of the same message (RFC 6455 5.4), so no byte of a match reaches the origin; a block
  closes both sides with 1008 (`rule` = the DLP rule, `proxy.dlp` as for bodies), a stream that is no valid
  client WebSocket with 1002. `Sec-WebSocket-Extensions` is removed from the handshake there (no
  permessage-deflate to hide messages in); an origin that answers with one anyway gets 502. Origin to client is
  copied unchanged. One record when the tunnel ends (`proxy.upgrade: "websocket"`).
- Long-lived responses (SSE and other streams) are passed frame by frame, with no timeout on a body over
  TCP. Over QUIC (inspected h3, and h3 to origins) quinn's defaults apply: a connection with nothing sent for
  30 s is closed (no keep-alive PING, so idle connections do not hold the UDP socket budget). An event stream
  needs a heartbeat (a comment line every ~15 s, as the SSE spec advises for proxies anyway). Not carried: other upgrades (h2c; their headers are
  dropped as hop-by-hop), WebSocket over HTTP/2 or HTTP/3 (RFC 8441/9220: ptproxy does not advertise extended
  CONNECT, so browsers open an HTTP/1.1 connection for it).
- Blocks in inspected TLS get a real 403 page. Bad origin certificate → 502 page
  (`upstream certificate rejected: ...`). `Host` ≠ TLS name → 421. Explicit CONNECT with SNI ≠ CONNECT host →
  dropped (`rule: sni-mismatch`). Transparent TLS/QUIC without SNI is inspected with a leaf for the destination IP
  when policy says inspect (`client.sni: false`): clients connecting by address work and are inspected; one that
  leaves SNI out but checks a host name fails its handshake with ptproxy (no origin is dialed), and one that does
  not check gets per-request rules (a `Host` other than the IP is 421). It is never tunnelled for want of a name.
  An old client that relies on an origin's default certificate: put that IP in `tls_inspection.bypass`.
- Gateway CA: `ptgw:/usr/local/etc/ptproxy/tls/gateway.pem`, `root:ptsign 0640` (dir `0750`), set by ptagent
  (`-tls-group ptsign`) so only the signer can `openat` it (worker and broker run as `ptproxy`). The worker asks
  the signer every 10 s which CA it signs with; the signer re-reads the bundle on mtime change, and retries
  while unusable.
- No usable CA (missing, unreadable, expired): TLS that policy says to inspect is refused, never tunnelled
  instead (`rule: ca-unavailable`, `error: gateway CA unavailable ...`): explicit CONNECT gets 503, transparent
  TLS and QUIC are closed. `bypass` destinations and plain HTTP are unaffected.
- Log fields: `path`, `tls` (`inspected` / `bypass`).
- Clients must trust the portti root (`trust-portti-root.sh`), otherwise the handshake fails
  (`client TLS handshake: ... does the client trust portti Root CA?`).

## HTTP/2 and KTLS (`src/inspect.rs`, `src/ktls.rs`)

- Inspection runs on hyper: ALPN `h2,http/1.1` towards clients and origins. h1 clients get keep-alive, h2
  clients get multiplexing; **every request/stream** is evaluated (host + path + user) and logged on its own
  line when its response body ends (`http`, `upstream_http`, body-only `bytes_up`/`bytes_down`).
  Upstream: one shared h2 connection per client connection, or a small pool (8) of h1 connections.
  `:authority`/`Host` ≠ TLS name → 421 (`rule: authority-mismatch`).
- TLS I/O is done by **nbtls** (separate repository, `../nbtls`: BSD-2-Clause library with its own contract
  and verification suite; Rust binding `nbtls-rs`, MIT):
  socket BIO, KTLS (`--ktls` → `NBTLS_F_KTLS`), error classification, tokio adapter. ptproxy only builds the
  `Ssl` objects (certs, ALPN, SNI, verification) and hands them to `nbtls::TlsStream::{accept,connect}`.
  (Before: a hand-written FFI `TlsStream` in ptproxy, removed.) Linked via `nbtls = { path = "../../nbtls/nbtls-rs" }`;
  in the build jail the sources are `/root/src` (this repo) and `/root/nbtls` (nbtls), so the same paths resolve.
- ClientHello is read with `MSG_PEEK` (stays in the socket for OpenSSL or for a bypass splice).
- Log fields `ktls` / `upstream_ktls`: `tx+rx`, `tx`, `rx`, `off` (from `BIO_get_ktls_send/recv`).
  Kernel side: `sysctl kern.ipc.tls.stats` (`enable_calls`, `ocf.tls13_gcm_encrypts/decrypts`, ...).
- Per-leg TLS settings (client = alice↔ptgw, ptgw is TLS server; upstream = ptgw↔origin, ptgw is TLS client):

  | flag (rc var) | values | default |
  |---|---|---|
  | `--client-ktls` (`ptproxy_client_ktls`) | `off` \| `tls12` \| `full` (experimental) | `tls12` |
  | `--upstream-ktls` (`ptproxy_upstream_ktls`) | same | `tls12` |
  | `--client-tls-max` (`ptproxy_client_tls_max`) | `1.2` \| `1.3` | `1.3` |
  | `--upstream-tls-max` (`ptproxy_upstream_tls_max`) | `1.2` \| `1.3` | `1.3` |

  `tls12` = KTLS (tx+rx) only for TLS 1.2 sessions; TLS 1.3 stays in userland, so KeyUpdate is safe (nbtls K6).
  `full` = KTLS for TLS 1.3 too; logged as `{"event":"experimental"}` because a KeyUpdate kills the session (K4).
  Capping a leg at 1.2 makes KTLS apply there (e.g. the internal client leg). Logs carry `tls_version` /
  `upstream_tls_version` next to `ktls` / `upstream_ktls`. Host loads `ossl` (`kld_list`) for in-kernel crypto.
- Same-kernel KTLS↔KTLS is broken on this host: see Notes (PR 296498); nbtls's tests only use one-sided KTLS.
- Process lifecycle: on SIGTERM the broker stops the worker and waits for it before exiting, so `service ptproxy
  stop/restart` never races the listeners; fatal startup errors are logged as `{"event":"fatal"}`.

## Middleware (`src/middleware.rs`, `middleware/`)

axum-like chaining of functions and crates, switched by cargo features. A middleware runs on every exchange
ptproxy looks into (plain HTTP, inspected h1/h2, inspected h3) **after policy allowed it**: request head on the
way to the origin, response head on the way back **before `response_rules`**. Blocked requests, portal
redirects, bypass/CONNECT tunnels and QUIC relays never reach one.

- API: crate `ptproxy-mw` (`middleware/api`) — trait `Middleware { name, on_request(&mut request::Parts, &Cx),
  on_response(&mut response::Parts, &Cx, &state) }`, `Flow::{Continue, Respond(Response<Bytes>)}`, helpers
  `on_request(name, fn)` / `on_response(name, fn)`, `Stack::new().with(..)`. Onion order: `on_request` in the
  order added, `on_response` reversed; an answer from layer *i* goes back through layers *i-1..0* only.
  `Cx`: request (record) id, client addr, org id, user (id, name, level), scheme, host, port, rule, policy version.
  `req.uri` is origin-form; `req.extensions` set in `on_request` comes back as `state`.
- May change: method, path/query, headers; status/headers on the way back. Cannot change host/port/scheme.
  Policy is **not** re-evaluated after a middleware (trusted, compiled-in code); response rules see the head as
  the middlewares left it.
- Built in `worker()` before `cap_enter` (logged `{"event":"middleware","chain":[..]}`): a middleware cannot open
  files or sockets while handling requests — read config at build time.
- Log: `proxy.middleware` = the middleware that answered (or replaced the origin's response); then
  `proxy.response: local` (and `origin.end: cancel` if the origin had answered).
- Features (default: none):

  | feature | kind | effect |
  |---|---|---|
  | `mw-via` | crate `ptproxy-mw-via` (`middleware/via`) | `Via: <proto> ptproxy` upstream (RFC 9110 §7.6.3) |
  | `mw-request-id` | function | `X-Request-Id: <access record id>` upstream |
  | `mw-nosniff` | function | `X-Content-Type-Options: nosniff` on responses lacking it |
  | `mw-no-trace` | function, `Flow::Respond` | TRACE answered 405 locally (never reaches origins) |
  | `dlp` (default) | crate `ptproxy-mw-dlp` (`middleware/dlp`) | request-body DLP from policy `dlp_rules` (see DLP) |

  A new crate: depend on `ptproxy-mw` only, add it to ptproxy's `Cargo.toml` as `optional` behind a `mw-*` feature,
  add a `#[cfg(feature = ..)]` line in `src/middleware.rs`.
- e2e (build jail only, loopback origin as a private app): `sh e2e/middleware.sh BINARY none|all`
  (`all` = built with all four features, e.g. `--target-dir target/mw-all`)..

## DLP: request bodies (`src/dlp.rs`, `middleware/dlp`)

Uploads are scanned as they stream (plain HTTP, inspected h1/h2/h3): the innermost layer of `Conn::forward`, after
the middlewares, right before the origin. Engine: crate `ptproxy-mw-dlp` (feature `dlp`, **on by default**; only dep
`regex`).

- Policy (per org or top level, mirrored in ptctl `internal/policy`): `dlp_rules`
  ```json
  {"name":"no-pii","action":"block|monitor|allow","hosts":["*"],"paths":[],"methods":["POST"],"users":[],"groups":[],
   "detectors":["credit_card","my_number","secrets"],
   "patterns":[{"name":"conf","regex":"社外秘|CONFIDENTIAL","max_len":64}],"keywords":["Project Falcon"],"min_matches":1}
  ```
  Every rule whose scope matches applies, in order, up to the first matching `allow` (exempts from the rules after
  it). One scan with the union of their detectors; a rule fires at `min_matches` findings (default 1; above 1
  only for `monitor` rules: a `block` rule stops at its first finding, since the findings before the Nth would
  already be out); `block` beats `monitor`.
- Detectors: `credit_card` (13–19 digits, single space/hyphen separators, first digit 2–6, Luhn), `my_number` (12
  digits or 4-4-4, 個人番号 check digit), `secrets` (PEM private keys, AWS `AKIA/ASIA…`, GitHub `gh?_`/`github_pat_`,
  Slack `xox?-`, Google `AIza…`; reported as `secrets:<kind>`; word boundaries are ASCII, so a key right next to
  Japanese text is found), `pattern:<rule>:<name>` (regex, RE2 syntax and meaning — Go validates, Rust compiles
  it with `\d \w \s \b \B` rewritten to RE2's ASCII classes), `keyword:<rule>` (case-insensitive). `x-www-form-urlencoded` is scanned decoded.
- How it stops: the scanner holds back the last *H* bytes (longest match a detector can make, + 2; patterns:
  `max_len`, ≤ 4096). A match not complete yet always starts in the held bytes, so **no byte of a match reaches the
  origin**; bytes before it may have. On a block the upstream request is aborted (h1 close / h2 RST_STREAM / h3 reset)
  and the client gets the 403 block page (`rule: <name>`). Memory: *H* bytes per request.
- Record: `proxy.dlp = {rules, action, findings:[{detector,count}], scanned, released, complete, undecoded,
  unavailable}` — counts only, never the matched text. `released` = bytes handed on towards the origin (it got at most
  these; a block stops before the chunk holding the match). An h1 upstream connection a block closed is recorded
  `end: cancel`, `ended_by: proxy` (h2/h3: only the stream is reset; the connection lives on).
- Fail-closed: a `Content-Encoding` body (gzip…) is not decoded → refused by a block rule in scope (`undecoded`),
  passed by monitor-only. Built without `dlp` (`--no-default-features`): a body in a block rule's scope is refused
  (`rule: dlp:unavailable`, event `dlp_unavailable`).
- Not covered: contents of zip-based/compressed files (docx, xlsx, pdf, zip), base64 multipart parts; a regex match
  longer than its `max_len` may start before the held bytes. Bidirectional streaming (gRPC) sees *H* bytes of delay.
  If an origin answers before the body ends, that answer reaches the client (the upload is still cut, the record says
  `block`).
- e2e (build jail, loopback recording origin): `sh e2e/dlp.sh BINARY dlp|nodlp`..
