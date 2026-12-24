# portti: overall algorithm flow (as of 2026-12-23)

Sources: the other docs here, ptproxy `src/{main,transparent,explicit,inspect,policy,quic}.rs`, log-platform.md.
The control plane is two planes (docs/org-plane.md): the operator plane (ptctl in ptcp) holds the frame (org registry with
the allocations the platform made, the top level, CA, categories, invitations); the org plane (ptorg + ptorgweb in
jail ptorg) holds each org's contents (directory, devices, connectors, wg sites, apps, rules), enrollment codes, the
direct-path coordinator, support grants and the org log view. No process holds both; ptagent merges them per gateway.
Control-plane traffic runs over a WireGuard mesh wg1 (ptgw 10.3.0.1, ptcp 10.3.0.2, ptorg 10.3.0.3).
The decision order follows the code (`transparent::serve_*`, `explicit::serve`, `Conn::decide` / `Conn::forward`,
`Ruleset::{evaluate, evaluate_response, tls_mode}`).

```mermaid
flowchart TD

%% =====================================================================
%% 1a. Operator plane (ptcp)
%% =====================================================================
subgraph CP["ptcp: operator plane"]
  direction TB
  OPS["operator (a person: invitation → own password → console session,<br/>HttpOnly cookie + X-Portti-CSRF; or an API token for machines)<br/>ptctl UI 10.0.0.3:8080"]
  PTCTL["ptctl: the frame vN · If-Match / 412 · history<br/>registry: id · name · login_domain · state (active / suspended)<br/>allocations nobody types: FIB · tunnel ptN, /24 of the pool, port, dns<br/>top level: require_auth · identity · wireguard · ruleset of no org<br/>ip / gre / ipsec sites · invitations (SHA-384 only)<br/>strict validation: Go internal/policy (ParseFrame)"]
  CAPA{"create org:<br/>a FIB below the least reported net.fibs?"}
  FEED["PUT /api/categories/feed<br/>UT1 blacklists.tar.gz + corrections"]
  CATB["ptcatdb build (cgo C ABI)<br/>stream feed → one trie per category<br/>reversed labels, in/out nodes, minimal + shared subtrees<br/>version = content hash"]
  ROOTCA["root CA P-256, 10y<br/>(key never leaves ptcp)"]
  PTAUTH["ptauth (10.3.0.2:8443, wg1 only)<br/>password PBKDF2 600k / token SHA-256<br/>API tokens SHA-384: admin (ptctl) · org (ptorg) · gateway (ptproxy)<br/>user kinds org / operator: a token touches its kind only<br/>at+jwt Ed25519, cnf.chn = channel, 10 min<br/>IdP portti-id+jwt · /v1/exchange · console tokens<br/>throttle 5 / 5 min per channel + user"]
  OPS -->|"orgs: create / rename / suspend / delete / invite<br/>PUT /api/frame/top"| CAPA
  CAPA -->|"yes"| PTCTL
  CAPA -->|"no: 409 (none reported: 503), nothing made"| OPS
  OPS --> FEED --> CATB --> PTCTL
  PTCTL --- ROOTCA
  PTCTL -->|"ptauth's token API (role admin)"| PTAUTH
end

%% =====================================================================
%% 1b. Org plane (jail ptorg)
%% =====================================================================
subgraph OP["ptorg jail: org plane"]
  direction TB
  ORGADM["org admin's browser<br/>(or a support grant holder: read only)"]
  WEB["ptorgweb (BFF, 10.0.0.8:8080, user ptorgweb)<br/>session in memory, HttpOnly SameSite=Strict cookie<br/>no token in the page, none of its own<br/>X-Portti-CSRF on changes · the session's org only"]
  PTORG["ptorg (user ptorg)<br/>console side 127.0.0.1:8091 · gateway side 10.3.0.3:8090<br/>per org: contents vN · history · audit log · support grants<br/>directory · devices · connectors · wg sites · apps · ruleset<br/>every change: frame re-read (conditional GET), Check(frame, every org)<br/>an error naming another org → only conflicts with another org"]
  ENR["enroll codes (15 min, memory, SHA-384)<br/>user device / connector / site router"]
  COORD["direct-path coordinator<br/>endpoints + NAT mappings from ptagent<br/>path reports (2 min)"]
  LOGV["org log view: ptquery (own client token, org scoped)<br/>each record rebuilt from a whitelist · no SQL<br/>≤ 24 h · 200 rows · 30 queries / min / org"]
  ORGADM -->|"cookie"| WEB -->|"the admin's console token"| PTORG
  PTORG --> ENR
  PTORG --- COORD
  PTORG --- LOGV
  PTORG -->|"login · credentials of org users (role org)"| PTAUTH
  PTCTL -->|"GET /api/frame · /api/invites<br/>(role orgplane, read only, wg1)"| PTORG
  PTCTL -.->|"catdb dir, nullfs read-only (lookups, policy tests)"| PTORG
end

%% =====================================================================
%% 2. Gateway agent (ptagent in ptgw)
%% =====================================================================
subgraph AG["ptgw: ptagent (poll every 2 s over wg1)"]
  direction TB
  POLL["GET /api/frame from ptctl · GET /api/contents from ptorg (ETag each)<br/>no policy written before the contents were fetched once"]
  MERGE["policy.Merge(frame, newest, applied):<br/>applied first, then each new version that fits;<br/>refused → keeps its last good one (or blocked)<br/>suspended → its rules replaced by block<br/>version = this gateway's generation"]
  REPORT["POST /api/agents/report to both planes<br/>frame / org versions · refused · fw · wg keys · net.fibs<br/>(ptctl drops the reasons: they are the org's)"]
  TRIES["fetch tries the new policy names<br/>(sha256 checked) → catdb/&lt;ver&gt;/ + current.json<br/>BEFORE the policy is written"]
  WPOL["write policy.json only if bytes differ<br/>(rename; never an invalid policy); state.json kept"]
  GRACE["tries no longer named: keep 15 s (catGrace)<br/>then remove from current.json + disk"]
  PFC["compile pf anchors<br/>portti/fw (L3/L4 rules) · portti/pa (inspect L4 / direct-only)<br/>portti/tun (per-org resolver, wg port)<br/>table portti_tunsrc = pool + every wg site's networks<br/>pfctl -a ... -f - (atomic, retried; table re-checked every 30 s)"]
  WGC["per org: wg pt&lt;n&gt; in org FIB<br/>peers = devices (ip/32) · connectors (ip + routes) ·<br/>wg sites (router ip + its networks)<br/>routes per FIB (site networks in FIB 0 too), lo0 host routes mirrored"]
  DNSC["unbound views per device tunnel address<br/>(app names only for allowed owners, else NXDOMAIN)"]
  RLY["ptrelay table (device ⇄ connector port pairs)"]
  CSR["gateway CA: key in ptgw, CSR → ptctl<br/>30 d, pathlen 0; renew at < 1/3 life"]
  FWLOG["tcpdump pflog0 → ptagent-fw.log<br/>(rule attributed by label)"]
  POLL --> MERGE --> TRIES --> WPOL --> GRACE
  MERGE --> PFC & WGC & DNSC & RLY
  MERGE --> REPORT
  POLL --> CSR
end
PTCTL <-->|"agent API 10.3.0.2:8080 (wg1)"| POLL
PTORG <-->|"gateway API 10.3.0.3:8090 (wg1)"| POLL
REPORT -.-> PTCTL & PTORG
POLL -.->|"endpoints, NAT mappings"| COORD
CATB -.->|"GET /api/categories/db/{ver}/{file}"| TRIES
ROOTCA -.->|"POST /api/ca/intermediate"| CSR

%% =====================================================================
%% 3. Client stack (alice / carol / connectors dc1, dc2)
%% =====================================================================
subgraph CL["client: ptclient → portti-agent (_portti) → portti-netd (root)"]
  direction TB
  ZC["ptclient / GUI<br/>(agent.sock, peer creds)"]
  AGT["portti-agent<br/>IdP tokens · session keep-alive · events<br/>device config pull every 30 s · app status every 3 s"]
  NETD["portti-netd<br/>X25519 key (never sent) · wg::Backend (kernel / GotaTun)<br/>routes, resolv.conf, connector pf portti/peers"]
  EN1["enroll CODE → netd keygen (pubkey only)<br/>→ portal /v1/enroll → netd apply"]
  LOGIN["login only when needed:<br/>IdP /v1/idp/token → POST /v1/session (exchange on this channel)"]
  PATH{"direct peer path"}
  HB["heartbeat ICMP every 2 s via tunnel<br/>dead after 15 s without reply"]
  RELAYQ{"app allows<br/>relay: encrypted?"}
  ONRELAY["use ptrelay endpoint<br/>(ciphertext only; observed endpoints only)"]
  DOWN["unreachable (p2p_failed_no_relay)<br/>gateway NEVER carries a direct app"]
  PROBE["same-port probes from wg port every 2 s<br/>ZLP1 + HMAC(X25519 own priv, peer pub)<br/>read back via BPF / wg socket"]
  BACK["pong after leaving direct (≤ 20 s old)<br/>→ back to direct; report decision"]
  ZC --> AGT --> NETD
  AGT --> EN1
  AGT --> LOGIN
  NETD --> PATH
  PATH -->|"direct first"| HB
  HB -->|"alive"| PATH
  HB -->|"dead"| RELAYQ
  RELAYQ -->|"yes"| ONRELAY --> PROBE --> BACK --> PATH
  RELAYQ -->|"no"| DOWN
end
AGT -->|"POST /v1/device/config {peers: path, up, ...}"| PORTALAPI
COORD -.->|"peers + endpoints (via portal relay)"| AGT

%% =====================================================================
%% 4. Packet entry at ptgw (pf)
%% =====================================================================
PKT(["packet from corp (bridge1) or an org tunnel pt&lt;n&gt;<br/>(device · connector · wg site) or an operator's site (ip / gre / ipsec)"])
subgraph PF["ptgw pf (in order)"]
  direction TB
  SPOOF{"antispoof<br/>&lt;portti_tunsrc&gt; (pool + wg sites) not on pt → drop (pf:wg-spoof)<br/>10.3.0.0/24 not on wg1 → drop (pf:ctl-spoof)<br/>(on pt, wg(4) already took each source from its own peer's key only)"}
  NAT["NAT corp / &lt;portti_tunsrc&gt; → 10.0.0.2"]
  RDR{"rdr?"}
  QUICK["quick pass: ptgw DNS 53 · 3128 · ICMP<br/>(per-org resolver on its gateway address)"]
  INTERNAL["quick block corp → internal nets (pf:internal)"]
  PA{"anchor portti/pa"}
  PAPASS["inspect L4: pass allowed devices → app addr:port<br/>(SNAT to org gateway, label ptpa:&lt;app&gt;)"]
  PADIRECT["direct app: block return<br/>ptpa:&lt;app&gt;:direct-only"]
  FW{"anchor portti/fw<br/>first match: proto / dst / ports / users / groups"}
  FWOK["allow → forward (no IP forwarding otherwise)"]
  FWBLK["block / fallback block (pf:fallback)"]
  SPOOF -->|"ok"| NAT --> RDR
  RDR -->|"TCP 80/443"| T3129
  RDR -->|"UDP 443"| Q443
  RDR -->|"to 10.1.0.1:3128"| E3128
  RDR -->|"none"| QUICK
  QUICK -->|"DNS"| UNB["local_unbound views<br/>(per device: app names)"]
  QUICK -->|"other"| INTERNAL --> PA
  PA -->|"inspect app, L4"| PAPASS
  PA -->|"direct app"| PADIRECT
  PA -->|"not an app"| FW
  FW -->|"allow"| FWOK
  FW -->|"block / no match"| FWBLK
end
PKT --> SPOOF
PAPASS -.->|"log"| FWLOG
FWBLK -.->|"log"| FWLOG
PFC -.->|"loads"| PA & FW
DNSC -.-> UNB

%% =====================================================================
%% 5. ptproxy process model
%% =====================================================================
subgraph ZP["ptproxy process model"]
  direction TB
  ROOT["root: open TLS dir → fork signer;<br/>open /dev/pf, bind 3128 / 3129 / udp 443 / portal 443,<br/>open policy dir, load CA certs"]
  SIGNER["signer (uid ptsign, no ptrace/core, cap_enter)<br/>only holder of the gateway CA key<br/>builds + signs leaves: one name/IP, no wildcard,<br/>≤ 7 d, registered leaf key only; logs leaf_issued"]
  BROKER["broker (uid ptproxy)<br/>resolve + connect, socket back via SCM_RIGHTS<br/>floor: ports 80/443, public addresses only<br/>+ services.json routes (ptauth, ptorg)<br/>+ private inspect apps (own read of policy) with SO_SETFIB(org)<br/>org + person proven by the broker: client socket<br/>(accepted on a listener) + ptauth token it verifies"]
  WORKER["worker (uid ptproxy, cap_enter)<br/>middleware stack built before cap_enter<br/>all request handling"]
  WATCH["watchers: policy (2 s, openat) → reload tries first, then swap<br/>catdb current.json (heap if fits 2×budget=physmem/16, else mmap)<br/>CA status from the signer every 10 s"]
  ROOT -->|"fork"| SIGNER
  WORKER <-->|"leaf for host / CA status"| SIGNER
  ROOT -->|"fork"| BROKER
  ROOT -->|"fork"| WORKER
  WORKER --- WATCH
end
WPOL -.->|"policy.json"| WATCH
TRIES -.->|"current.json"| WATCH
CSR -.->|"gateway.pem"| SIGNER

%% =====================================================================
%% 6. Front ends
%% =====================================================================
T3129["transparent :3129<br/>DIOCNATLOOK → original dst"]
E3128["explicit :3128<br/>absolute-form HTTP / CONNECT"]
Q443["QUIC :443 (udp)"]
P443["public portal 10.0.0.2:443<br/>(connectors enrolling; nothing proxied)"]

HANDLE["handle(): Access::begin<br/>channel = origin_of(client).channel_kind"]
T3129 --> HANDLE
E3128 --> HANDLE
P443 --> HANDLE
WORKER -.-> HANDLE

HANDLE -->|"Transparent, port 80"| TH["read request head<br/>host = Host header (else orig IP)"]
HANDLE -->|"Transparent, other port"| TT["MSG_PEEK ClientHello → SNI<br/>(stays in the socket)"]
HANDLE -->|"Explicit"| EX["parse target → host:port<br/>(CONNECT or http://)"]
HANDLE -->|"Portal front"| PORTAL

TH --> PH{"host = login.portti?"}
TT --> PH
EX --> PH
PH -->|"yes"| PORTAL
PH -->|"no"| IDENT

%% =====================================================================
%% 7. Identity
%% =====================================================================
subgraph ID["identity: who / org / level"]
  direction TB
  IDENT{"explicit with<br/>Proxy-Authorization?"}
  BASIC["Basic name:token → ptauth (token method)<br/>name → user id, else UNKNOWN_LOGIN + login<br/>org must agree with origin's org"]
  BADCRED["407 (wrong creds always)<br/>503 if ptauth unavailable"]
  ORIGIN["origin_of(client), first match:<br/>1. device / connector tunnel address (wg:key)<br/>2. site: its networks (wg site: also its router's address) → org (never a user)<br/>3. portal session channel → user id → org<br/>(ip:addr only with identity.ip_bound)"]
  WHO["Who {org, user, level: device | user}"]
  IDENT -->|"yes"| BASIC
  BASIC -->|"ok → level user"| WHO
  BASIC -->|"bad"| BADCRED
  IDENT -->|"no"| ORIGIN --> WHO
end

WHO --> RA{"no org and<br/>require_auth?"}

%% =====================================================================
%% 8. Classification and the decision core
%% =====================================================================
subgraph DEC["decision core (policy.rs, scope = org ruleset or top level)"]
  direction TB
  CAT["classify(host)<br/>site_aliases (union-find) → names<br/>recategorize (first match, replaces)<br/>else tries of this gateway (deepest in/out wins)<br/>else uncategorized<br/>named but missing trie → cats.missing"]
  TLSM["tls_mode (TLS only):<br/>bypass hosts → inspect hosts →<br/>bypass_categories → inspect_categories → default"]
  APP{"evaluate_app:<br/>host / addr is a private app?"}
  APPD["app decision: app:&lt;name&gt;<br/>:port · :anonymous · :direct-only<br/>private literal not an app → block"]
  RULES["rules.evaluate, first match:<br/>applies_to(users / groups)<br/>hosts OR categories (block + missing trie → matches all: fail-closed)<br/>paths / methods / request_headers (skipped where not visible)<br/>except: host (+aliases) [+ paths] → skip rule;<br/>path unknown at CONNECT → inner (decide per request)<br/>none → default"]
  DEC_OUT{"Decision<br/>action + rule + require user?"}
  CAT --> APP
  APP -->|"yes"| APPD --> DEC_OUT
  APP -->|"no"| RULES --> DEC_OUT
end

RA -->|"no"| CAT

%% portal / login requirement at the front
RA -->|"yes"| RAQ{"channel can hold<br/>a portal session?"}
RAQ -->|"plain HTTP / explicit GET"| R302["302 → https://login.portti/?return=url"]
RAQ -->|"TLS / CONNECT and inspectable"| INSPECT
RAQ -->|"no channel / not inspectable"| RAREF["403 · 407 (explicit) · close (TLS)"]

%% =====================================================================
%% 9. Outcome by visibility
%% =====================================================================
DEC_OUT --> VIS{"what is visible?"}
VIS -->|"plain HTTP"| PL{"action"}
VIS -->|"TLS / CONNECT"| TLSQ{"name known, CA ready<br/>and tls_mode = inspect?"}
CAT -.-> TLSM -.-> TLSQ

PL -->|"block"| B403["403 block page"]
PL -->|"warn"| WACK{"acked for<br/>org + who + rule + host?"}
WACK -->|"yes"| SERVEPLAIN
WACK -->|"no"| WPEND["pending warn → page from the request handler"] --> SERVEPLAIN
PL -->|"allow, require user unmet"| UNMET["note_needed (5 min, for ptclient)<br/>302 portal / 403"]
PL -->|"allow"| SERVEPLAIN["inspect::serve_plain<br/>(hyper, Connection: close)"]

TLSQ -->|"yes"| INSPECT
TLSQ -->|"no: bypass"| BYP{"action"}
BYP -->|"block"| CLOSE["close connection<br/>(explicit: 403 before 200)"]
BYP -->|"warn, not acked"| UNSHOW["block, warn: unshowable"]
BYP -->|"allow, require user unmet"| UNMET2["note_needed → close / 407"]
BYP -->|"allow"| TUN["broker connect (SNI name, not client IP)<br/>splice tunnel; ClientHello still in socket<br/>tls: bypass, kind flow"]
DEC_OUT -.->|"explicit CONNECT: block+inner / warn / unmet<br/>but inspectable → decide per request"| INSPECT

%% =====================================================================
%% 10. TLS inspection
%% =====================================================================
subgraph INS["TLS inspection (inspect::serve)"]
  direction TB
  INSPECT["(explicit: 200 Established, then SNI must = CONNECT host<br/>else drop: sni-mismatch)"]
  LEAF["mint leaf for host (gateway CA, ≤ 7 d,<br/>cached 24 h, shared P-256 key)"]
  ACC["nbtls TlsStream::accept<br/>ALPN h2, http/1.1 · KTLS per leg (tls12 default)"]
  HY["hyper server: every h1 request / h2 stream →"]
  INSPECT --> LEAF --> ACC --> HY
end
HY --> DECIDE
SERVEPLAIN --> DECIDE

%% =====================================================================
%% 11. Per request: Conn::decide
%% =====================================================================
subgraph RQ["per request / stream: Conn::decide"]
  direction TB
  DECIDE{":authority / Host = TLS name?"}
  M421["421 authority-mismatch"]
  CONT{"POST /.well-known/ptproxy/continue?"}
  CFORM["verify MAC (worker key):<br/>org, who, host, rule, ttl, expiry<br/>ok → ack for warn_ttl (≤ 10k, memory) → 303<br/>bad → 403 rejected"]
  SCH{"scheme"}
  PLAINW{"front decided warn<br/>and still not acked?"}
  WPAGE["warn page 403 + Continue form<br/>(warn: shown)"]
  REID["re-resolve identity per request<br/>(unless creds on the connection)"]
  RA2{"no org + require_auth<br/>+ portal usable?"}
  PRED["portal: GET → 302 login.portti?return<br/>non-GET → 511"]
  REVAL["categories + evaluate_app / rules.evaluate<br/>with path, method, headers"]
  RACT{"action"}
  RBLK["403 block page (rule, policy version)"]
  RUNMET["note_needed → portal 302 / 511 or 403"]
  DECIDE -->|"no"| M421
  DECIDE -->|"yes"| CONT
  CONT -->|"yes"| CFORM
  CONT -->|"no"| SCH
  SCH -->|"http (decided by front)"| PLAINW
  PLAINW -->|"yes"| WPAGE
  PLAINW -->|"no"| FWD
  SCH -->|"https"| REID --> RA2
  RA2 -->|"yes"| PRED
  RA2 -->|"no"| REVAL --> RACT
  RACT -->|"warn, not acked"| WPAGE
  RACT -->|"block"| RBLK
  RACT -->|"require user unmet"| RUNMET
  RACT -->|"allow / warn acked"| FWD
end

%% =====================================================================
%% 12. Forward: middlewares, DLP, upstream, response phase
%% =====================================================================
subgraph FW2["allowed exchange: Conn::forward"]
  direction TB
  FWD["middlewares on_request (order added)<br/>via · request-id · no-trace ..."]
  MWR{"Flow::Respond?"}
  MWLOCAL["local answer, back through layers i-1..0<br/>(proxy.middleware, response: local)"]
  DLPP{"DLP: dlp_for(host, path, method, user)<br/>all rules in scope, up to first allow"}
  DLPREF["refuse: Content-Encoding body (undecoded)<br/>or built without dlp (dlp:unavailable) → 403"]
  DLPSCAN["stream scan, hold back last H bytes<br/>credit_card (Luhn) · my_number · secrets<br/>pattern (regex, max_len) · keyword<br/>urlencoded decoded"]
  DLPHIT{"block rule reached<br/>min_matches?"}
  DLPBLK["abort upstream (h1 close / h2 RST_STREAM / h3 reset)<br/>403 block page; record counts only"]
  CONN{"alt-svc h3 known<br/>for host:port?"}
  H3["broker UDP → QUIC h3 upstream<br/>origin failure → mark broken, TCP"]
  TCPU["broker TCP (SO_SETFIB for org apps)<br/>nbtls connect, verify /etc/ssl/certs<br/>ALPN h2 (shared) / h1: one per request in flight,<br/>opened in parallel, ≤ 8 at once, 8 kept idle"]
  BADCERT["502 upstream certificate rejected"]
  RESPH["response head"]
  MWRESP["middlewares on_response (reversed)<br/>nosniff ..."]
  RR{"response_rules (first match):<br/>scope hosts / paths / users / groups<br/>content_types · status · max_bytes"}
  RPASS["pass (allow = whitelist)"]
  RBLOCK["403 while head unsent<br/>(incl. Content-Length > max_bytes)"]
  RCAP["Cap: stream until max_bytes<br/>then cut mid-flight, action: block"]
  BODY["stream body to client<br/>record per request at body end<br/>http, upstream_http, bytes, ktls, tls_version"]
  FWD --> MWR
  MWR -->|"yes"| MWLOCAL
  MWR -->|"no"| DLPP
  DLPP -->|"none in scope"| CONN
  DLPP -->|"cannot scan + block in scope"| DLPREF
  DLPP -->|"scan"| DLPSCAN --> DLPHIT
  DLPHIT -->|"no (or monitor only)"| CONN
  DLPHIT -->|"yes"| DLPBLK
  CONN -->|"yes"| H3 --> RESPH
  CONN -->|"no"| TCPU
  H3 -.->|"origin h3 broken"| TCPU
  TCPU -->|"verify ok"| RESPH
  TCPU -->|"verify fail"| BADCERT
  RESPH --> MWRESP --> RR
  RR -->|"allow / no match"| RPASS --> BODY
  RR -->|"block"| RBLOCK
  RR -->|"max_bytes, no Content-Length"| RCAP --> BODY
end
TCPU -.->|"dial via"| BROKER
TUN -.->|"dial via"| BROKER
H3 -.->|"udp via"| BROKER

%% =====================================================================
%% 13. Transparent QUIC
%% =====================================================================
subgraph QU["transparent QUIC (quic.rs)"]
  direction TB
  QI["client Initial packets<br/>nbtls initial_open on a copy (RFC 9001 keys)<br/>reassemble CRYPTO (reordered, multi-packet PQ hello)"]
  QSNI["SNI → same identity / categories / tls_mode"]
  QD{"decision"}
  QINS["inspected: ptproxy is the client's h3 server<br/>(quic_inspect.rs) → each request like TCP"]
  QREL["bypass + allow: relay datagrams untouched<br/>one connection per flow (foreign DCID dropped)<br/>close when idle"]
  QDROP["drop: blocked / login needed / warn /<br/>unregistered without portal / portal name<br/>→ browser falls back to TCP"]
  QI --> QSNI --> QD
  QD -->|"inspect"| QINS
  QD -->|"bypass allow"| QREL
  QD -->|"otherwise"| QDROP
end
Q443 --> QI
QINS --> DECIDE

%% =====================================================================
%% 14. Login portal (login.portti, answered by ptproxy)
%% =====================================================================
subgraph PO["login portal (portal.rs)"]
  direction TB
  PORTAL["portal TLS (leaf from gateway CA)<br/>any path on login.portti"]
  PLOG["login form → ptauth /v1/login {channel}<br/>→ at+jwt → session channel → user id (memory)<br/>refresh cookie __Host-portti_session (8 h, rotated, channel-bound)"]
  PORTALAPI["client API relays (routes over wg1):<br/>/v1/enroll → ptorg · /v1/device/config → ptorg (+X-Portti-Channel, ptorg agent token)<br/>/v1/idp/token → ptauth · /v1/session (exchange) · GET/DELETE session"]
  PORTAL --> PLOG
  PORTAL --> PORTALAPI
end
PLOG -->|"gateway token"| PTAUTH
PORTALAPI -->|"ptorg agent token"| PTORG
PORTALAPI --> PTAUTH
PLOG -.->|"session makes the next request a user"| ORIGIN
R302 -.-> PORTAL
EN1 --> PORTALAPI
LOGIN --> PORTALAPI
PORTALAPI -.->|"enroll → new device / connector / wg site → the org's next version"| PTORG

%% =====================================================================
%% 15. Logs
%% =====================================================================
subgraph LG["log platform"]
  direction LR
  REC["Access records (JSON line)<br/>type access: conn / request / flow · upstream<br/>type event · fw (ptagent)"]
  LP["logpush on every node<br/>tail, spool, push"]
  COL["ptcollect (ptlog 10.0.0.6)<br/>POST /v1/ingest, fsync, 200<br/>/var/db/ptlog/raw"]
  PTQ["ptquery (ptq 10.0.0.7, GlueSQL)<br/>store via nullfs read-only<br/>tables + views"]
  REC --> LP -->|"HTTPS"| COL -->|"nullfs ro"| PTQ
end
BODY -.-> REC
B403 -.-> REC
CLOSE -.-> REC
QREL -.-> REC
FWLOG -.-> LP
PTQ -->|"/api/logs · /api/stats · /api/query (operator)"| PTCTL
PTQ -->|"org scoped, whitelisted"| LOGV

%% ---------------- styles ----------------
classDef deny fill:#fde2e2,stroke:#c0392b,color:#000
classDef ok fill:#e2f5e6,stroke:#2e7d32,color:#000
classDef auth fill:#fff4d6,stroke:#b7791f,color:#000
class M421,RBLK,B403,CLOSE,UNSHOW,DLPBLK,DLPREF,RBLOCK,BADCERT,QDROP,FWBLK,PADIRECT,BADCRED,RAREF,DOWN deny
class BODY,TUN,QREL,FWOK,PAPASS,RPASS ok
class R302,PRED,RUNMET,UNMET,UNMET2,WPAGE,CFORM,PORTAL,PLOG auth
class CAPA auth
```
