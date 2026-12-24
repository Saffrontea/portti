# portti TODO

Status words: **done** = verified live in the lab; **built** = code + unit tests, not run for real;
**type-checked** = compiles against the real OS APIs only; **open** = not started.

## 1. Clients on the platforms people actually use

The client was developed and verified on FreeBSD only. FreeBSD clients are rare: until the items
below are done, Linux / macOS / Windows count as unsupported.

### Linux (first: most testable here)
- [ ] Test environment: unprivileged LXC container on the dev machine (lxc + subuid present).
  - [ ] root on the dev machine (user): `USE_LXC_BRIDGE="true"` in /etc/default/lxc-net,
        `systemctl enable --now lxc-net`, `<user> veth lxcbr0 10` in /etc/lxc/lxc-usernet
  - [ ] `~/.config/lxc/default.conf` (idmap, veth on lxcbr0), Debian container with systemd,
        systemd-resolved, nftables, iproute2 (image download)
  - [ ] reach the lab from outside: host pf `rdr` of the host LAN address udp 51820 and the relay
        ports (41000–41009) to ptgw 10.0.0.2 (host change: needs approval)
- [ ] "remote" devices (outside corp): policy `wireguard.remote_endpoint`; the enrollment code says
      which endpoint the device gets (today devices always get the corp one, 10.1.0.1:51820)
- [ ] End to end in the container (userspace WireGuard = GotaTun): enroll, tunnel, login, inspect
      apps, direct apps, DNS, per-app status, relay / unreachable behind double NAT, probes back
- NetConfig for Linux (`net::Linux`):
  - addresses / routes via iproute2 — **built**, verified against real `ip` in a network namespace
    (`tests/linux_netns.rs`, `unshare -rn`)
  - DNS via systemd-resolved (`resolvectl dns/domain ~./default-route`, `revert`) — **built**
    (command sequence unit-tested; never run against a real resolved)
  - DNS without resolved: resolv.conf replace/restore — **built**
  - [ ] NetworkManager-managed resolv.conf (no resolved): NM would overwrite our file
  - connector filter via nftables (own table `inet portti_peers`, replaced whole) — **built**
    (rules unit-tested; `nft` not installed here, never loaded)
- [ ] Kernel WireGuard on Linux (`ip link add type wireguard` + `wg`) — needs a real kernel with the
      module (VM or host); not covered by LXC
- [ ] Probes on Linux kernel wg (raw UDP + AF_PACKET, `PORTTI_PROBE_FWMARK` for wg-quick) — **built**
- Packaging: systemd units for portti-netd / portti-agent + sysusers (`client/linux/`) — **built** 2026-12-23
  (`systemd-analyze verify`, sysusers dry run, agent hardened to exposure 1.5; never run on a real host)

### macOS
- [ ] NetConfig (ifconfig / route), DNS via configd/scutil (resolver per interface) — **open**
- WireGuard = GotaTun (no kernel wg); probes through GotaTun's socket — tap **done** on FreeBSD,
  macOS BPF code **type-checked**
- [ ] launchd units; signing / network extension question (a real Mac app needs NEPacketTunnel)

### Windows
- [ ] WireGuard backend: wireguard-nt (kernel) — **open** (no backend at all today)
- [ ] NetConfig (addresses, routes), DNS (per-interface DNS / NRPT) — **open**
- probes (raw UDP + SIO_RCVALL) and heartbeat ICMP — **type-checked**
- [ ] service packaging; IPC over named pipes (the core's IPC is Unix sockets only)

### Mobile (iOS / Android)
- [ ] VPN extension / VpnService around the core (GotaTun) — **open**

## 2. Private Access

- Relay: stable ports — **built** 2026-12-23 (slot = hash of org + device key + connector key, linear
  probing; adding/removing a pair moves another only on a hash collision run, ≈ n/256). Live 2026-12-23:
  `tests/orgs_relay_probe.py` ALL OK
- [ ] Relay: one relay, on the gateway; more relays / choice by location
- [ ] Relay is all-or-nothing per connector (one WireGuard peer carries all its direct apps); a
      per-app subset would mean narrowing allowed IPs while on the relay
- [ ] Connector's "back to direct" rule compares the device's report time with its own clock:
      assumes synchronized clocks
- [ ] IPv6: probes, heartbeats, relay, DNS views are IPv4 only
- [ ] Asymmetric breaks: a connector that detects a dead path while the device does not may flap
      between relay and direct (self-correcting, not dampened)
- DNS: names are answered per device on the tunnel only — **done** (FreeBSD client). The gateway
  sees which app names a device asks (documented trade-off)

## 3. Identity

- [ ] Real IdPs: OIDC (Google, Okta…), SAML, SCIM provisioning — the design has a slot for them
      (ptauth's own password IdP is just one method)
- [ ] Cookie sessions only for the HTTPS-only explicit proxy case (discussed, not done)

## Orgs (tenants)

Model, API, UI, ptproxy, ptagent, client — **built** (Go/Rust unit tests). Live state: see ../docs/ and verification.md.
- Orgs in their own FIB on the gateway — **done** (net.fibs=4 on host and in ptgw; underlay unaffected)
- Two orgs with the same private net in the lab (dc2/app2/carol, 10.4.0.0/24 twice) — **done**
- Encrypted relay and same-port probes with two orgs — **done** (`tests/orgs_relay_probe.py`)
- devfs rulesets of the lab jails hid nothing — **fixed** 2026-12-17 (nested includes; see ../docs/orgs.md)
- [ ] Sites over real tunnels (GRE / IPsec interfaces in the org's FIB); today a site is source prefixes
- [ ] SCIM (Users/Groups) onto the org directory; external IdPs per org
- Org admins: console token refresh — **built** 2026-12-23 (password login opens an 8 h console session in
  ptauth, rotating refresh token, `POST /api/login/refresh` / `/api/logout`, UI renews 1 min before expiry;
  revoke ends it). Live 2026-12-23: `tests/console_session.py` ALL OK (login, refresh rotates, the spent
  token 401, still not global, logout ends it)
- Org admins: audit log of who changed what — **done** 2026-12-23: every non-read admin API call (global admin
  token or an org admin's console token) is recorded after it is answered: actor by id, source, route + path
  values, org, status, policy version before → after; never bodies. `<data>/audit.jsonl` (fsync per record, a
  torn last line is cut on open), `GET /api/audit` (global, `?org=`), `GET /api/orgs/{org}/audit` (that org's
  admins: their org, the global admin's changes there too), pages by `before`, UI table. Audited calls run one at
  a time (a feed upload holds the others for its build). Live: records of the test runs (200 / 412 / 422)
  What changed, also 2026-12-23: `policy.changed` (the sections that differ between the two versions: top-level
  keys, `orgs[id]` added / removed, `orgs[id].<key>`) and `detail` from the handler (created ids and names, a
  field's from → to, user groups, group members, `credential: token|password`, enrollment expiry, catdb version
  from → to, corrections per host from → to, capped at 100 + count); never passwords, tokens or codes (tested).
  Live: a group created and deleted shows its id, name, members and the sections
- [ ] Audit log to the log platform (ptcollect) as a copy (tamper-resistant off ptcp; ptctl's file stays the source):
      needs a per-source retention in ptcollect (raw hours go after 14 days), a ptquery view scoped by org
- Audit: refused calls, console logins and logouts — **done** 2026-12-23. Every call refused by auth (reads too),
  with `refused` (why) and who the token was as far as it can be told (`console` user by id, an API token by id,
  `unknown` with the first 12 hex of its SHA-384, `none`); logins (ok / wrong password / no such user / throttled / not an admin,
  the typed login capped at 128), failed refreshes, logouts. Never a token, password or refresh token (tested).
  Refused records: at most 20 per source and minute, the rest counted into the next (`suppressed_before`). Live:
  a made-up token and a login of nobody recorded; console_session.py ALL OK
- API tokens, no shared secrets in ptctl or ptauth — **done** 2026-12-23 (`internal/apitoken`): every credential of
  either API is a token with an id, a name, a role (ptctl: admin / agent; ptauth: admin = ptctl, gateway = ptproxy),
  who issued it, an optional expiry and its last use (to the minute). `portti_<id>_<256 random bits>`; the store
  (`<data>/tokens.json`, 0600, flock across processes) keeps only SHA-384, compared in constant time. Issued once
  (shown once), revoked at once: `/api/tokens`, `/api/ptauth/tokens` (relayed, `created_by` names the ptctl token),
  UI section; the last usable admin token is not revoked over the API (409). No special first token: the host
  issues it (`ptctl token create|list|delete|verify`, same for ptauth); the running service notices and ptctl
  records it (`host`). Audit actors are `token` (id, name, role). The `-admin-token-file` / `-agent-token-file`
  / `-gateway-token-file` flags are gone; deploy-ptctl.sh keeps each holder's file working (verify, else issue;
  restarts what reads it). Live: deploy issued 4 tokens, rerun reissues none; revoke → 403 with "no such token
  (revoked?)"; orgs_e2e_idor 89/89, orgs_relay_probe 33/33, direct_path 12/12, dns_views 16/16, console_session 9/9.
  Found on the way: the broker took an unreadable policy file for "no private apps" silently; it now says so
  (`broker_policy_unreadable`, once per failure) and keeps the apps read last
- Operator plane / org plane split — **done** 2026-12-23 (docs/org-plane.md, "As built"): ptctl holds the frame only
  (registry with allocations nobody types, top level, invitations); ptorg (jail `ptorg`) each org's contents, history,
  audit log, enrollment, the direct-path coordinator, the org log view (whitelist) and support grants; ptorgweb the
  org console (BFF: HttpOnly cookie, no token in the page or in ptorgweb); ptagent merges frame + contents per
  gateway (a refused org keeps its last good version); ptauth role `org` and user kinds. Control-plane tunnel: a
  mesh of ptgw, ptcp, ptorg. Live: console_session, orgs_e2e_idor, dns_views, direct_path, orgs_relay_probe,
  direct_fail (see the run of 2026-12-23)
- Site links per org and gateway capacity — **done** 2026-12-23 (docs/org-plane.md step 7): a `wg` site is a peer of the
  org's tunnel made by enrollment (org console: Sites; the router's own key), its networks taken from that key only
  (pf `portti_tunsrc`); ptctl refuses an org beyond the least reported `net.fibs`. Found on the way: ptorg's validation
  errors told an org another org's id, site name and networks; now only "conflicts with another org".
  Live: site_link 22/22 and the whole suite again
- [ ] GRE / IPsec site links made by the platform as well (today only WireGuard; gre/ipsec/ip sites stay the operator's)
- Per-person operator logins — **done** 2026-12-23 (docs/org-plane.md "As built"): invitation → own password → console
  session (HttpOnly cookie, CSRF header, renewed), audited per person; API tokens stay for machines. Live:
  operator_login 18/18
- [ ] Operators: a second factor (TOTP or WebAuthn) for the console; the session cookie `Secure` once TLS is there
- The log platform's tokens, same model — **done** 2026-12-23: `ptlog/apitoken` (`portti-apitoken`) is the Rust side
  of `internal/apitoken`: the same tokens.json and token format (each side tested on what the other writes),
  flock, reread on change, last use, `token create|list|delete|verify` (root writes keep the directory's owner:
  ptcollect / ptquery run as their own users). ptcollect: role `node`, the node is the token's name, one per node
  (`/var/db/ptcollect`); ptquery: role `client` (ptctl's, `/var/db/ptquery`). Refusals logged (id or fingerprint, 20
  a minute). `--tokens DIR` (one SHA-256 file per client) is gone; setup-logs.sh keeps each file working
  (`token_file` in lablib.sh, shared with deploy-ptctl.sh). Live: 8 node tokens + ptctl's issued, every node's
  token used, no refusal since; ptctl's log views work (orgs_e2e_idor)
- Other secrets hashed with SHA-384 — **done** 2026-12-23: ptauth user tokens (`{"sha384"}`), refresh sessions
  (keys), enrollment codes, ptproxy's Basic-auth cache key. Live: bob's token reissued (test credentials
  updated), the old sessions revoked (they could no longer match); categories_creds e2e ALL OK on the new ptauth.
  Not changed: passwords (PBKDF2-HMAC-SHA256, a KDF; a different question), content digests (catdb, key ids)

## 4. UI

- [ ] GUI front end (framework undecided; no WebView for security; the core is Rust with a C FFI,
      the CLI in Go is provisional)
- [ ] Admin UI for policy / status (`/api/direct/status` exists)

## 5. How the lab is worked on

- Live test scripts in the repo (`tests/`, helpers in `lab.py`, no fixed sleeps but the deliberate
  hold) — **done** 2026-12-23 (the old scratchpad scripts recovered from transcripts, rewritten for orgs):
  `direct_path.py` (p2p-check: direct sees the device's own address, inspect is SNATed, gateway untouched; 12/12,
  3 s), `direct_fail.py` (p2p-fail / unreachable: no relay allowed → unreachable with the reason, admin sees down,
  `ptclient watch` told, back in 2 s; app removed → the gateway's direct-only refuses; 20/20), `dns_views.py`
  (per-device views, corp address and connectors get none, other org's resolver unreachable; 16/16),
  `orgs_relay_probe.py` (relay-test, probe-test, one.sh, ux-test; 33/33), `console_session.py`, `orgs_e2e_idor.py`
- `install-client.sh`: one build for any number of jails (`install-client.sh [--org-id ID] JAIL...`,
  `PORTTI_BUILD=0` for a second org's jails), install/restart only what changed — **built** 2026-12-23. The
  single-process client migration (netd `import-key`, `portti_device.rc`) is removed: no jail had its state.
  Live 2026-12-23: alice+dc1, carol+dc2 installed; a rerun with nothing changed takes 0.4 s, no restart
- Source sync: `sync-src.sh` (rsync --delete) — **done**; rsync installed on the lab host with pkg. One rsync for
  every tree incl. nbtls*, refuses a clock skew — **done** 2026-12-22
- Verify what runs after each deploy (process start time vs binary mtime) as part of the install scripts —
  **done** 2026-12-22 (`lablib.sh` `restart_wait`; no fixed sleeps, restart only what changed)

## URL categories (2026-12-21)

Crate `catdb` (tries, build, aliases, C ABI), ptproxy rules/warn/TLS by category, ptctl API/UI, ptagent sync —
**built** (unit tests, cgo in the build jail, e2e `ptproxy/e2e/urlfilter.sh` 30/30). Not live yet.
- Real UT1 feed built and measured — **done** 2026-12-21 (5.8M hosts, 15 s, peak RSS 376 MB, tries 137 MB; see verification.md)
- Builder: feed streamed, buffers sized from exact bounds — **done** 2026-12-21 (peak 376 → 312 MB on FreeBSD,
  334 → 251 MB on Linux; same output). The label table was not the main cost (1.3M distinct labels)
- Builder memory: accepted as is (2026-12-21). A real deployment builds as a batch job (the `ptcatdb build` CLI on
  a build host, outside ptctl), and ptctl only picks up finished versions. The in-process build behind
  `PUT /api/categories/feed` is a lab convenience. If memory matters again: build the categories one at a time and
  the union from their tries (the keys, ~140 MB, are what is left); why FreeBSD peaks ~60 MB above Linux was not
  looked into
- Live: deployed, feed uploaded, verified from alice over transparent plain and inspected TLS, policy restored —
  **done** 2026-12-21. Two moments without tries (policy before tries, tries removed before the policy) were found
  live and fixed in ptproxy and ptagent
- Explicit proxy with credentials (an org user) against category rules — **done** 2026-12-23 (e2e
  `ptproxy/e2e/categories_creds.sh`, real ptauth on loopback, ALL OK): per group (games blocked for sales, warned for
  eng; gambling allowed for eng only), a wrong / another user's token 407, CONNECT carries the user inside, no
  credentials → authenticate (never decided)
- `require_auth` omitted now means **true** (ptproxy and ptctl, also a top-level PUT) — 2026-12-23. Before, an omitted
  field let traffic of no org be decided by the top level, so leaving credentials off escaped the org's per-user
  rules, and ptctl's seed policy (default allow) was an open proxy. `false` must be written (a guest network);
  seed and ptgw's first policy default to block. Live was explicit `true`: unchanged
- [ ] Transparent mode in the e2e (needs pf)
- Listing a category's entries (trie walk with seek, pages of ≤1000) and the diff to the previous version
  (ptctl keeps current + previous) — **built** 2026-12-23: `GET /api/categories/{id}/entries|diff`, UI,
  `ptcatdb list|diff`. Real UT1 feed: a page 0.01–0.1 ms; diff scans ≤200k entries per request (~0.14 s,
  adult whole 3.5 s → 23 pages). Live 2026-12-23: entries 7–14 ms per request on ptcp; diff verified with a
  throwaway correction (diff-check.portti.invalid → games, then [] again: back to 83459f094f6e6a56): games diff
  1 change in 0.18 s, gambling none in 0.13 s; ptctl keeps exactly current + previous
- Categories on response_rules / dlp_rules scopes — **done** 2026-12-23: `categories` beside `hosts` (one of them
  required); a missing trie: block / monitor apply, allow (exemption) does not. Looked up only when a phase has a
  category-scoped rule, with that phase's policy. ptctl validates the ids, ptagent fetches their tries. Unit tests
  (Rust + Go mirror), e2e `categories_creds.sh` (exe blocked / card blocked on a gambling host only; trie gone →
  both on every host, the eng allow gone). Not live (no live policy names categories)

## Lab host

- [ ] No port forwarding (`rdr`) from outside to jails; host pf is NAT + `pass all`.

## Known issues

- [ ] ptproxy `bytes_up` counts only the request body/tunnel bytes, not the rewritten request head.
