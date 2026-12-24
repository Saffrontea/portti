# Orgs (tenants) and groups

See also [org-plane.md](org-plane.md): which plane owns what.

portti is multi-tenant. The policy holds **orgs**; everything a tenant owns lives in its org, and traffic
of no org is decided by the top level. Go `ptctl/internal/policy` (`org.go`) ⇄ Rust `ptproxy/src/policy.rs`.

- **Ids, not names**: an org is referred to by its `id` (`o` + 12 hex) everywhere a machine refers to it
  (API paths, enrollment codes, the client's install option and device file, pf anchors and labels, key
  files, logs). `name` is display text and need not be unique. `login_domain` (optional, unique) is the
  one thing a person types to name an org: `alice@acme.example`.
- **Org** = `{id, name, login_domain?, fib, wireguard{ifname, net, port, dns}, admins{users,groups},
  groups[], users[], devices[], sites[], connectors[], private_apps[]}` + its own ruleset (`default`,
  `tls_inspection`, `firewall`, `rules`, `response_rules`). Names are unique within the org; user and group
  ids across orgs. Every user or group a rule, app or `admins` names must exist in the org.
- **Groups** are entities `{id, name, description?}` (flat; SCIM-shaped); membership is on the users
  (`users[].groups`, names of the org's groups). Renaming a group (or user) rewrites every reference;
  deleting one that rules, apps or admins name is refused (it could widen a selector to everyone).
- **Top level** (`default`, `tls_inspection`, `firewall`, `rules`, `response_rules`, `require_auth`,
  `identity`, `wireguard{pool, endpoint_host, connector_host, relay, nat_*}`): for traffic tied to no org;
  its rules cannot name users or groups.
- **Which org a connection is** (`origin_of` / `OriginOf`, first match): a device's or connector's tunnel
  address (each org has its own tunnel net), a **site** (`sites: [{name, kind: ip|gre|ipsec, sources}]` —
  a branch tunnel or a plain routed network: it tells the org, never a user), then who authenticated
  (the user's id → its org). An origin's org and a logged-in user's org must agree (otherwise refused).
  `require_auth` now means "an org must be known": site traffic is decided by its org's rules, and only a
  rule that needs a person sends it to log in.
- **Routing per org (VRF)**: one wg(4) interface per org (`pt<n>`, in interface group `pt`, its own port
  and gateway key `ptgw:/usr/local/etc/ptagent/wg-<org id>.key`), in the org's FIB. The org's FIB holds its
  tunnel net, its connectors' routes and a default route out; FIB 0 (ptproxy, unbound) holds every org's
  tunnel net and no org's private routes. Orgs in different FIBs may use the same private addresses; orgs
  in the same FIB may not (validated). ptproxy's broker dials an org's inspect app with `SO_SETFIB`,
  for a client it has proven to be the org's itself (see private-access.md), never on the worker's word. pf:
  per-org rules on the org's own interface and sources (anchors `portti/tun`, `portti/pa`, `portti/fw`; labels
  `ptfw:<org>/<rule>`, `ptpa:<org>/<app>`, `pttun:<org>/...`, `-` = top level). DNS views per device, so
  two orgs' `wiki.corp` are two names.
- **Org admins**: `admins` selects users/groups of the org. They log in at ptctl (`POST /api/login`
  `{org_id?, user, password}` → ptauth `POST /v1/console/token` → a 15 min console token, type
  `portti-console+jwt`, aud `ptctl`, no channel) and may use their org's endpoints only; membership is
  checked on every request. The login also opens a console session in ptauth (8 h from the login, never
  extended; refresh token rotates, stored under channel `console:ptctl` so neither the portal's nor the IdP's
  refresh takes it): `POST /api/login/refresh {refresh_token}` → a fresh token (re-checked as admin),
  `POST /api/logout` ends it, revoking the user's sessions ends it too. The UI renews 1 min before expiry. The global admin keeps the admin token (orgs, top level, agents, all logs).
- **Client**: `install-client.sh --org-id <id>` fixes the org (portti-agent `--org-id`): codes of other orgs
  are refused (by ptctl and the client), logins name the org. The device file records `org_id`/`org_name`.
- Access log: top-level `org` (id), client part `org`, `user` (name) and `user_id`.
- **Relay and probes with two orgs** (`tests/orgs_relay_probe.py`, run on the dev machine): relay allowed in both orgs → one relay pair per org (own ports, rules labelled per org);
  both settle direct; each device's UDP to its connector blocked → both on the relay (alice after 17 s),
  each reaches its own org's `10.4.0.20` (app1 / app2) through it, the relay carries both pairs, ptproxy
  and the direct-only refusals see nothing, each org's `direct/status` shows only its pair; block kept 30 s
  → still relay; lifted → same-port probes bring both back to direct within seconds, dc1/dc2 follow, relay
  idle; policy restored. carol needs bpf (devfs ruleset 12) for the probes, as dc1/dc2.
- **Both orgs e2e + IDOR** (`tests/orgs_e2e_idor.py`, run on the dev machine): per org tunnel/DNS/inspect L7+L4/direct/web/org rules and logs; another org's gateway,
  resolver, devices, connectors unreachable, gateway FIBs apart; IdP and portal logins as another org's
  user (by name, `name@domain`, `org_id`, or the user's id) refused, another org's identity token refused
  on this channel (403), console tokens 403 on all 23 endpoints of the other org and 10 global ones, own-org
  paths naming the other org's objects 404, own policy referencing them 422, logs/status per org only;
  another org's enrollment code refused by the client and ptctl, the device key untouched and the tunnel
  back after a netd restart. Found and fixed on the way:
  - **IDOR**: a login name that resolved to nobody was passed to ptauth as typed — and ptauth keys
    credentials by user id, so typing another org's user id logged in as that user (identity token issued
    across orgs) or locked them out (ptauth's per-user throttle). Now such names go as `unknown`
    (`policy::UNKNOWN_LOGIN` / `auth.UnknownLogin`; no user may have that id) with the typed text in a
    separate `login` field, which ptauth throttles them by (so no shared bucket, and names of nobody behave
    like real ones) and logs.
  - **Client**: a refused enrollment replaced the device's WireGuard key (the tunnel then failed after the
    next netd restart). A new key now waits in `wg.key.pending` and becomes the key only when a device
    enrolled with it is applied.
  - Portal records had no org: now set from the origin like other traffic (connectors on the public
    portal, from their outside address, stay without one: nothing there names an org).
- **devfs rulesets**: the lab's own rulesets 10 (ptgw), 11 (alice), 12 (dc1, dc2, carol)
  were `include $devfsrules_jail_vnet` + one line. devfs(8): "Include commands in the referenced ruleset
  are not resolved" — ruleset 5 is mostly includes, so nothing was hidden and those jails saw ~72 host
  device nodes. Now the source stays readable with includes (`lab/host/devfs.rules.in`) and is **expanded
  at build time**: `lab/host/devfs-expand.awk` (base awk) inlines every include recursively against
  `/etc/defaults/devfs.rules` (unknown or cyclic includes are errors), and
  `lab/host/install-devfs-rules.sh` (on the host, as root) writes the flat `/etc/devfs.rules`, reloads it and
  applies it to the running jails (`devfs -m … rule -s N applyset`). Result: 9–11 nodes per jail, bpf only
  where ptagent (pflog) or portti-netd (probes) needs it. Verified after a jail restart and with the two-org
  relay/probe test (ALL OK).

| API (ptctl, admin side) | who | |
|---|---|---|
| `POST /api/login` `{org_id?, user, password}` | anyone | console token + refresh token for an org admin |
| `POST /api/login/refresh`, `POST /api/logout` `{refresh_token}` | the session | next console token (rotates) / end the session |
| `GET/POST /api/orgs`, `PUT/DELETE /api/orgs/{org}` | global | create: id, tunnel (a /24 of `wireguard.pool`, port ≥ 51830, `pt<n>`) and fib assigned; `name`, `login_domain` changeable |
| `GET/PUT /api/policy` | global | top level only (`orgs` refused) |
| `GET /api/orgs/{org}`, `GET/PUT /api/orgs/{org}/policy` | org | the org's ruleset, `private_apps`, `sites`, `admins` |
| `GET /api/orgs/{org}/policy/test?host=&user=&method=&path=&port=&proto=` | org | apps by proto/port (default tcp/443) |
| `GET/POST /api/orgs/{org}/users`, `PUT/DELETE …/users/{name}` | org | rename rewrites references; delete refused while referenced, removes the user's devices |
| `PUT …/users/{name}/password`, `POST …/token`, `POST …/revoke` | org | → ptauth (by user id) |
| `POST …/users/{name}/enroll`, `POST …/connectors/{name}/enroll`, `GET …/connectors`, `DELETE …/connectors/{name}` | org | codes carry the org |
| `GET/POST /api/orgs/{org}/groups`, `PUT/DELETE …/groups/{name}` `{name?, description?, members?}` | org | |
| `GET /api/orgs/{org}/direct/status`, `GET /api/orgs/{org}/logs` | org | |
| `GET /api/logs?org=`, `/api/stats`, `POST /api/query`, `/api/agents`, `/api/policy/history` | global | |
| `POST /api/orgs/{org}/query` | org | SQL over the org's records only |
