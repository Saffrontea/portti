# Identity: ptauth, login portal, devices, ptclient

## Identity, login portal & ptauth

Principle: a user identity is only ever bound to a **channel** the network can vouch for, never
to a bare address by default. ptauth proves *who*; the policy (ptctl) says *what they may do*.

- **Directory** (an org's `users`): `{"id","name","groups"}`. `id` is stable (ptctl assigns
  `u` + 12 hex; token `sub`, ptauth's credential key, future SCIM id); `name` is what rules and
  devices of the org use and can be renamed (`PUT /api/orgs/{org}/users/{name} {"name"}` rewrites
  every reference). No credentials in the policy.
- **Channels** (`Origin::channel`, Go `OriginOf(..).Channel`): how traffic from a client address may carry a user.
  - `wg:<key>` — `devices[].wg_key` set: the device's WireGuard address, bound to its key by wg(4).
  - `ip:<addr>` — bare address; only when `"identity": {"ip_bound": true}` (legacy: spoofable,
    shared behind NAT). Without it, IP-only devices count for nothing (pf user rules skip them too)
    and such clients cannot hold portal sessions.
- **Devices**: `{"ip","user"[, "wg_key"]}` — identity without login. A device registered to a user
  carries only that user (someone else logging in on it is refused).
- **Login portal** (`src/portal.rs`, `login.portti`): answered by ptproxy itself on any path (Host / SNI /
  CONNECT; corp DNS points it at 198.18.0.1 so pf rdr brings it to ptproxy). Leaf from the gateway CA.
  Unauthenticated + `require_auth` on a channel that can hold a session: plain HTTP and inspected
  TLS → 302 to `https://login.portti/?return=<url>` (non-GET inside TLS → 511); bypassed TLS → closed;
  explicit non-inspectable CONNECT → 407. No channel → no portal (407 / 403 / closed).
  Login → ptauth → access token (Ed25519, `cnf.chn` = channel, 10 min) → session `channel → user id`
  (in memory). Refresh token in `__Host-portti_session` (HttpOnly, Secure, SameSite=Lax; rotated on use,
  8 h absolute, bound to the channel); the portal page renews while open, and a redirect to the portal
  silently refreshes and bounces back. Cross-origin POSTs refused; `return` must be absolute http(s)
  and not the portal.
- **Proxy credentials** (explicit, CLI): `HTTP_PROXY=http://<name>:<token>@10.1.0.1:3128` — Basic,
  checked by ptauth (`token` method), cached until the access token expires. They identify the
  connection, so they need no trusted channel. Wrong credentials are always 407.
- **ptauth** (`ptctl/cmd/ptauth`, `internal/auth`, on ptcp `10.0.0.3:8443`): credential backends behind
  one interface (`password` = PBKDF2-SHA256 600k, `token` = SHA-256), sessions/credentials in
  `ptcp:/var/db/ptauth/store.json` (0600, refresh tokens hashed), signing key `signing.key`.
  Failed logins throttled per channel and per user (5 / 5 min → 429). A try is reserved before its secret is
  checked (tries in flight count), so parallel tries are held to the same 5; secret checks run at most one per
  CPU at once.
  Operators see and lift lockouts through ptctl: `GET /api/ptauth/throttles` (key `chn:<channel>` for gateway logins,
  `src:<source>` for IdP and console logins, `user:<id>` or `typed:<name of nobody>`; failures in the window, `blocked`, `until`) and
  `POST /api/ptauth/throttles/clear {keys}` (admin; audited in ptctl, logged by ptauth with who asked).
  API: `GET /v1/keys` (public JWK set) · gateway token: `POST /v1/login {method,user,secret,channel,refresh}`,
  `/v1/refresh`, `/v1/logout` · admin token: `/v1/admin/users/{id}/{password,token,revoke,credentials/{method}}`.
  Tokens: `ptcp:/usr/local/etc/ptauth/{admin,gateway}.token` (gateway copy at `ptgw:/usr/local/etc/ptproxy/ptauth.token`).
- **Broker routes** (`ptgw:/usr/local/etc/ptproxy/services.json`, `--services`): the only way to a
  non-public address. The worker names a route (`ptauth`), never a host; the broker resolves the
  route's name (`ptauth.portti.internal` → ptgw `/etc/hosts`) and dials its fixed port. Client-driven dials
  never use routes (public-only floor unchanged). Read once at start (restart to change).
- **Control-plane tunnel** (`setup-ctl-tunnel.sh`, rc `lab/jails/common/porttiwg.rc` in ptgw and ptcp): WireGuard `wg1`
  ptgw `10.3.0.1` ↔ ptcp `10.3.0.2` (UDP 51821, keys made in each jail). All gateway ↔ control-plane traffic
  rides it: ptproxy → ptauth (`ptauth.portti.internal`) and → ptctl enrollment relay (`ptctl.portti.internal`), both
  `10.3.0.2` in ptgw's `/etc/hosts`; ptagent → ptctl agent API. ptauth listens only on `10.3.0.2:8443`; ptctl
  serves the agent API on `10.3.0.2:8080` (`-agent-listen`) and the admin API + UI on `10.0.0.3:8080`
  (agent token refused there). ptcp sets `net.inet.ip.rfc1122_strong_es=1`, so 10.3.0.2 is only reachable
  through wg1 (verified: a bridge0 neighbour routing via ptcp gets through with it off, not with it on);
  ptgw pf drops 10.3.0.0/30 sources not on wg1 (`pf:ctl-spoof`). Bearer tokens stay as a second layer.
- Access log: `org`, `user` (name), `user_id` and `channel` (`wg` / `ip` / empty).
- Org rules may add `"users": [...]` and/or `"groups": [...]`; such a rule only matches those users of the org.
- Proxy credentials: `<name>:<token>` where the connection's origin names the org, else
  `<name>@<login domain>:<token>`. User API: see "Orgs" above.

## WireGuard devices (`cmd/ptagent/wg.go`, `cmd/ptctl/enroll.go`, `client/core/src/device.rs`)

- Per org `"wireguard": {"ifname":"pt1","net":"10.2.1.0/24","port":51830,"dns":"10.2.1.1"}` (top level:
  `endpoint_host`, `connector_host`, `pool`). ptagent creates the org's interface in ptgw (gateway = first
  host), keeps its private key in `ptgw:/usr/local/etc/ptagent/wg-<org id>.key` (never leaves ptgw), reports
  the public keys to ptctl on every poll (`X-Portti-Wg-Keys: <org>:<key> …`), and makes the peer set exactly
  the org's `wg_key` devices (`key → ip/32`) and connectors. Host needs `if_wg` (`kld_list`).
- Policy checks: a `wg_key` device's ip must be a host of its org's `net` other than the gateway; IP-only
  devices may not use tunnel addresses; org nets and site sources never overlap.
- pf (`setup-wg.sh` installs `lab/jails/ptgw/etc/pf.conf`): org tunnels (group `pt`) 80/443 → rdr to ptproxy like
  corp; DNS/3128/ICMP to ptgw's corp address; each org's resolver/ICMP on its own gateway address and its
  WireGuard port from corp in anchor `portti/tun`; internal nets blocked; NAT. **Antispoof**:
  `block drop in quick on ! pt from 10.2.0.0/16` (`pf:wg-spoof`) — a tunnel address is only believed on an
  org tunnel, where wg(4) only accepts each peer's own address.
- Enrollment: org admin `POST /api/orgs/{org}/users/{name}/enroll` (ptctl UI "enroll device") → one-time code (15 min,
  in memory). Device: `ptclient enroll CODE` — the client core makes the X25519 key pair (x25519-dalek,
  RFC 7748 vector tested), sends only the public key to `https://login.portti/v1/enroll` (ptproxy relays it over
  the `ptctl` route, no channel needed); ptctl allocates the next address, registers `{ip, user, wg_key}`
  (new policy version) and answers address/gateway/endpoint/server key; the core validates the answer
  (address/base64 characters only); the key pair is made and kept by portti-netd, which brings the tunnel up
  (see "Client" below: privilege separation, `wg::Backend`) and re-applies it at boot. Re-enrolling makes
  a new key: remove the old device from the policy.

## Identity levels, token exchange & ptclient ("log in only when needed")

- **Levels**: `device` (a registered device: WireGuard key, or a bare address under `ip_bound`) and `user`
  (a person authenticated: a session on the channel from portal login or token exchange, or proxy
  credentials on the connection). Access log field `level`.
- **Rules**: `"require": "user"` on an allow rule. Matched at a lower level → not the action but a login:
  plain HTTP / inspected TLS → 302 to the portal (`?return=`), non-GET → 511, explicit inspectable CONNECT
  → inspected and redirected per request, otherwise 407 (explicit) / closed (bypassed TLS). The gateway
  remembers it per channel for 5 min (`needed`) so the client agent can ask the person.
- **Tokens** (JWS `typ`): access `at+jwt` (bound to a channel, `acr: "user"`, what gateways honour) vs
  identity `portti-id+jwt` (ptauth's own IdP; `aud: "ptauth-exchange"`, no channel, 15 min). ptproxy refuses
  anything but `at+jwt`.
- **ptauth IdP + exchange**: `POST /v1/idp/token` (`grant_type` `password` | `refresh_token`; IdP session
  7 days absolute, rotating, revocable with the user's other sessions) and `POST /v1/exchange`
  (`subject_token`, `subject_token_type`, `channel` → access token, never outliving the subject token).
  Subject tokens are checked by a `SubjectVerifier` per type (`urn:portti:params:oauth:token-type:id_token`
  today); an external IdP (OIDC id_token, SAML via a broker) is another verifier — nothing after the
  exchange changes. Portal (channel-bound) and IdP (client) refresh tokens never cross; presenting one to
  the wrong side burns it.
- **Portal client API** (`https://login.portti`): `POST /v1/idp/token` (relayed; user names → ids;
  `source` set by the gateway), `POST /v1/session` (`Authorization: Bearer <identity token>` → exchange on
  this device's channel; device owner must match), `GET /v1/session` (`channel/user/level/expires_in/needed`),
  `DELETE /v1/session`.
- **Client** (`client`), privilege-separated (like ptproxy's broker split):
  ```
  ptclient / GUI (any user in group portti) ──agent.sock──► portti-agent (_portti) ──netd.sock──► portti-netd (root)
     FFI remote mode                        HTTP, IdP tokens, enrollment,       WireGuard key (made here,
                                            session keep-alive, events          never sent), tunnel, routes
  ```
  - **Core** (`client/core`, Rust; `staticlib`/`cdylib` + the two daemons): one JSON command surface for the
    C ABI (`include/portti_client.h`: `portti_client_new/call/string_free/free`, envelope `{"ok"}` /
    `{"error":{"kind"}}`) and the IPC; methods `login/session/status/logout/tick/enroll/device/up/down`,
    remote mode adds `next_event`. Embedded mode (core in-process) remains for platforms where the OS
    already separates privilege (mobile VPN extensions) and for `ptclient -local`. rustls + ring (no
    OpenSSL); secrets behind `SecretStore`.
  - **IPC** (`ipc.rs`): NDJSON over a Unix socket, `{"id","method","args"}` → `{"id","ok"|"error"}`,
    `subscribe` → `{"event":…}` stream. Peer credentials per connection (`getpeereid` / `SO_PEERCRED`):
    netd accepts only the agent's uid and root (socket 0600 owned by `_portti`); the agent accepts root,
    itself and group `portti` (socket 0660 `_portti:portti` in a 0750 dir). Windows named pipes later.
  - **WireGuard** (`wg/`): one typed model (`Key`, `Cidr`, `Config`, `Status`) and `wg::Backend`
    (`ensure/set/get/destroy`, `set` = exact replacement) with a kernel backend (`wg/tool.rs`: wg(8)
    `setconf` via stdin + `show dump`; FreeBSD and Linux) and a userspace one (`wg/uapi.rs`: the
    cross-platform UAPI socket — GotaTun / wireguard-go / boringtun). **GotaTun** (`wg/gotatun.rs`, cargo
    feature `gotatun`, crate 0.11 with `ring`): embedded in netd on its own tokio runtime; GotaTun creates the
    tun and serves the UAPI socket (`/var/run/wireguard/<if>.sock`, root only), and from then on it is
    configured through the same `Uapi` code — `portti-netd --wg-backend gotatun --wg-if tun10` (FreeBSD's
    tun crate wants `tunN`; tun is point-to-point, so `NetConfig` sets `inet <addr> <gateway> mtu 1420`).
  - **Enrollment**: `ptclient enroll CODE` → agent → netd `keygen` (public key only comes back) → portal
    `/v1/enroll` → netd `apply`. netd keeps `wg.key` + the applied device (`/var/db/portti/netd`, root 0700)
    and re-applies it at start; the agent keeps the key-less device and IdP tokens (`/var/db/portti/agent`).
  - **ptclient** (`client/cli`, provisional Go CLI, cgo, statically linked): `status/login/session/logout/
    enroll/device/up/down/watch/version [-json]`; `-local` embeds the core (`run` loop) instead.
  - **Build**: `client/build.sh [test]` (test: cargo test, go vet, go test first; cargo, then Go with the core's SHA-256 stamped via `-X`: Go's build
    cache does not see the `.a`, so without it a Rust-only change would not be relinked). `install-client.sh
    [--org-id ID] [jail ...]` (`PORTTI_TEST=1` tests, `PORTTI_BUILD=0` no build, `PORTTI_RESTART=1`): builds once in
    `build`, installs `portti-netd`/`portti-agent`/`ptclient`, rc `portti_netd`/`portti_agent`, root CA, user `_portti`,
    group `portti` into each jail; restarts a daemon only when its binary, rc, CA or `--org-id` changed (netd →
    agent too). Linux: systemd units + sysusers in `client/linux/` (verified offline only).
  - Direction: core in Rust, any UI on top (no WebView), GotaTun for userspace WireGuard.
