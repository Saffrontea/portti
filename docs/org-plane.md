# Operator plane and org plane (design, 2026-12-23)

Status: steps 1–7 built and live in the lab (2026-12-23). It replaced the ptctl where one process,
one listener and one page served both the global admin and org admins, and
the global admin could rewrite anything inside an org.

## As built

| process | where | code | data |
|---|---|---|---|
| ptctl (operator plane) | ptcp, 10.0.0.3:8080 (operators), 10.3.0.2:8080 (gateways, ptorg) | `cmd/ptctl` | `frame.json` + `history/`, `invites.json`, tokens, CA, catdb, `audit.jsonl` |
| ptorg (org API) | jail `ptorg`, user `ptorg`: 10.3.0.3:8090 (gateways), 127.0.0.1:8091 (the BFF) | `cmd/ptorg` | `orgs/<id>/{contents.json,history/,audit.jsonl,support.json}`, tokens |
| ptorgweb (org BFF) | jail `ptorg`, user `ptorgweb`: 10.0.0.8:8080 | `cmd/ptorgweb` | none (sessions in memory) |
| ptagent | ptgw | `cmd/ptagent` | `/var/db/ptagent/state.json` (generation, frame, each org's applied contents) |

- Model: `internal/policy/split.go` (`Frame`, `OrgFrame`, `Contents`,
  `Merge`, `Frame.Check`); ptproxy's document is unchanged except that its
  `version` is the gateway's own generation counter (it grows when what
  ptproxy runs changes).
- Shared pieces: `internal/audit` (records, per-org logs, refusals),
  `internal/httpx`, `internal/ptauthc` (ptauth client, console token check),
  `internal/ptq`, `internal/catview` (ptctl's catdb read only),
  `internal/ptest` (policy tests).
- Tokens: ptctl `admin` / `agent` / `orgplane` (ptorg: the frame and the
  invitations, read only); ptauth `admin` (ptctl) / `org` (ptorg) /
  `gateway`; ptorg `agent` (ptagent, and ptproxy's relays); ptquery `client`
  `ptorg`. ptorgweb holds none.
- Network: the control-plane WireGuard tunnel is a mesh of ptgw, ptcp and
  ptorg (10.3.0.1–3, `setup-ctl-tunnel.sh`); ptproxy's `org_route` (`ptorg`)
  carries enrollments and the devices' direct configuration to ptorg.
- ptorg reads ptctl's catdb through a read-only nullfs mount (the published
  versions are world-readable; the feed and corrections are not).
- The direct-path coordinator moved to ptorg (the endpoints ptagent observes
  are posted there; ptorg computes each device's configuration from its own
  merge of the frame and every org's contents).
- Site links (step 7): a site of kind `wg` is a peer of the org's tunnel
  (its router's tunnel address and key, the site's networks as its
  allowed-ips), in the org's contents. The org admin issues a site code in
  the org console (Sites), the router enrolls with its own key through the
  portal; ptagent adds the peer, routes the networks in the org's FIB and in
  FIB 0, and puts them in pf's `portti_tunsrc` table (pf.conf rdr's, NATs and
  antispoofs by it instead of the bare pool). Its networks may not overlap
  the tunnel pool, the gateway's inside network, its own connectors' routes
  or any other org's tunnel nets and sites. Lab: jail `site1` (10.0.0.9, its
  networks stood for by lo1 10.5.1.0/24, `lab/jails/site/portti-site.sh`,
  `setup-site-lab.sh`); live test `tests/site_link.py`.
- Capacity: each agent reports `net.fibs`; ptctl creates an org only in a
  FIB every gateway that reported in the last minute has, else 409 (and
  503 before any gateway reported), leaving nothing behind.
- An org admin never reads about another org: a validation error (or a
  gateway's rejection) that names another org says only "this conflicts
  with another org".
- Operators (people): ptauth users of kind `operator`, ptctl's directory
  `operators.json`. Joined by invitation (an admin API token or an
  operator names them, `POST /api/operators/invite`; they choose their
  password, `POST /api/operators/accept`), logged in at ptctl's console
  (`POST /api/login`: ptctl keeps the console session in memory under an
  HttpOnly SameSite=Strict cookie, renews it, needs `X-Portti-CSRF` on
  changes), audited as `operator` (id, name). Removing one ends their
  sessions and their ptauth credentials. API tokens stay for machines.
  Live test `tests/operator_login.py`.
- One-time conversion (`zsplit`, removed after use): `policy.json` v191 ->
  frame v192 + contents v1 per org; ptctl's audit records of what was done
  inside an org (and console logins) moved to that org's log; ptauth's users
  marked `org`. The old whole policies (they held the orgs' contents) were
  moved out of the jails and then deleted.

## Why

- An org's policy is the org's to operate. The operator runs the platform
  (who the tenants are, where their traffic goes); it does not write a
  tenant's rules, users or apps, and does not read them.
- A request from an org admin must never pass through a process that holds,
  or could hold, operator authority: otherwise every handler, buffer and log
  line of that process is a leak path to watch forever. So the org side is
  not "ptctl with another listener" but processes of its own, with no
  credential that reaches the operator plane.

## Processes

| process | who calls it | owns (writes) | holds | never holds |
|---|---|---|---|---|
| **ptctl** (operator plane) | operators (API tokens, role admin) | the org registry, the top-level policy, categories, the CA, API tokens | operator authority | any org admin credential (refused) |
| **org BFF** (ptorgweb) | org admins' browsers | nothing | the browser session (HttpOnly cookie; no token in the page) | any authority of its own: it calls the org API with the org admin's own credential |
| **org API** (ptorg, org plane) | the BFF (with the org admin's console token) | each org's contents, its history, its audit log | a ptauth token of role `org`, a ptquery token, a read token for the registry | anything accepted by ptctl's admin API |
| **ptagent** (distribution, per gateway) | — | nothing | read tokens: ptctl (frame) and org API (org parts) | write access to either |

ptagent merges and validates; no process can write both the frame and an
org's contents.

## Who owns what

Operator (ptctl), the **frame**:

- org registry: `id`, `name`, `login_domain`, state (active / suspended);
  the allocations (`fib`, `wireguard` ifname / net / port / dns, site links)
  are made by the platform and only shown (see Provisioning)
- shared-network claims: a site of kind `ip` (an org's traffic recognised by
  source prefix on a network several orgs share, e.g. the lab's corp LAN) is
  the operator's, because a prefix an org could name itself could capture
  another org's traffic
- top-level policy: `require_auth`, `identity`, `wireguard` (pool, endpoint,
  connector host), the top-level ruleset (traffic of no org)
- categories (feed, corrections), CA, ptctl's API tokens
- org lifecycle: create (with a one-time invitation for the first admin),
  suspend, resume, delete; a new invitation (it works only while the org
  has no admin: ptctl keeps its SHA-384, ptorg checks it)

Org (org API), the **contents** of one org:

- `admins`, `users`, `groups`, `devices`, `connectors`, `private_apps`
- its sites on links of its own (kind `wg`, step 7): ask for one, name it,
  its prefixes; the link itself is made by the platform
- the ruleset: rules, response / DLP rules, TLS inspection, firewall,
  custom categories, recategorize, site aliases, default
- enrollment codes for its devices and connectors (addresses from the
  frame's `wireguard.net`)
- versions + history per org (`If-Match` as today), its audit log

The current `policy.json` (one document, orgs inside) is split once into the
registry + top-level (ptctl) and one store per org (org API); no reader of the
old shape remains.

## Provisioning (the frame is never hand-written)

Creating an org allocates its whole frame and deploys it to the gateways;
nobody types a FIB, a network or a port. The operator's write operations on
an org are its lifecycle only: create, suspend, resume, delete. ptctl shows
the allocations; there is no endpoint that sets them.

- **create**: ptctl allocates from free pools: the FIB, the WireGuard tunnel
  (ifname, /24 out of the pool, port, dns = gateway address), and records
  them in the registry; ptagent on each gateway creates the interface, puts it
  in the FIB, adds the routes and the pf anchors, and reports "provisioned"
  per org. Built: ptctl's create and update accept no allocation at all.
- **sites**: an org's site comes in on a link of the org's own (WireGuard
  site-to-site, IPsec, GRE). The link decides the org, so a site's prefixes
  are only routes inside the org's FIB and cannot capture another org's
  traffic. The org asks for a site (org API); the platform allocates the
  link (interface, keys, peer config to hand to the site) and ptagent deploys
  it. Today's `sites` (prefixes only; GRE / IPsec links set up by hand) are
  converted once: `ip` sites into the frame, the others into links.
- **boot-time limits**: what can only be set at boot (`net.fibs`) is sized
  when the gateway is prepared (enough FIBs for its share of orgs), and the
  gateway reports its capacity; creating an org only takes a free slot and
  is refused, not half-done, when none is left.
- **delete**: the reverse, by the same path: ptagent tears down the links and
  anchors, the slots go back to the pools (a FIB is reused only after its
  routes are flushed).
- the lab: `setup-org2-lab.sh` keeps building the client jails (those stand
  for the customer's side), but the org itself is made by one call to
  ptctl and enrollment, nothing on the gateway by hand.

## Distribution and validation

ptagent fetches the frame from ptctl and each active org's contents from the
org API (version + ETag each), merges them into the policy ptproxy reads, and
validates the merge with the same `internal/policy` code:

- an org's contents stay inside its frame: addresses in its `wireguard.net`,
  private apps in its FIB, no names, keys or ids that collide with another
  org's (keys, user / group ids are unique across orgs), only categories that
  exist
- a version of an org that does not validate is not applied: that org keeps
  its last good version and the failure is reported: the org sees why (other
  orgs' ids replaced by "another org"), the operator only that version N was
  refused (the reason is about the org's contents); a reason that names
  another org reaches the org only as "conflicts with another org"; other
  orgs are not affected. Contents already applied go first, so a new version of one org
  cannot push out what another org has (an address or key it claims too).
- a suspended org: its traffic is blocked (fail-closed), its contents kept
- the org API validates on write as well (fast feedback), but the gateway's
  check is the one that counts

ptagent reports per org which version is applied, to both planes. It never
writes a policy before it has fetched the orgs' contents once (a gateway
that cannot reach ptorg keeps what it runs).

## Identity (ptauth)

- New role `org` for ptauth's API tokens: console login / refresh / logout for
  org users, and credential management (password, token, revoke, delete) of
  org users. Not: ptauth's token API, gateway logins, operator accounts.
- ptauth learns a user's kind (`org`, later `operator`), set with its first
  credential and never changed: an `org` token touches org users only, an
  `admin` token operators only, a gateway logs in org users only (a login of
  the other kind fails like an unknown user). A store with a user of no kind
  is refused at start.
- The role `admin` stays ptctl's (operator plane) and is not given to the
  org plane.

## Support access (operator into an org)

None by default. An org admin grants a support session: who (an operator,
by token id or later by person), until when (capped, e.g. 24 h), read only.
During it the operator uses the same org view an org admin has, read only,
through the org API with a short grant token. Granting, revoking, expiry and
every read are in the org's audit log. Built: the admin grants it in the org
console (for whom, 5 min to 24 h) and hands the `zsup_` token over; the
holder opens it in the org console; no change, credential, enrollment code
or grant is reachable with it. (ptctl does not record it: ptorg holds no
credential that could write to ptctl.)

## What an org sees of its logs

The org API serves an org view: it queries ptquery (own client token, org
scoped) and rebuilds each record from a whitelist. No SQL for orgs; filters
are structured; per-org limits on range, rows and rate (ptquery is shared).

| record | shown | not shown |
|---|---|---|
| web access | time, user (id + name), device (tunnel address), host, path, method, decision, rule name, category, status, bytes, duration, inspected or not | raw error text, kTLS / key shares, connection ids |
| firewall | source, destination, port, proto, decision, rule name | — |
| identity | console logins and enrollments: in the org's audit log; portal / IdP logins: not yet (ptauth's records name no org) | — |
| errors | a coarse reason: origin unreachable, name did not resolve, refused by policy, TLS to origin failed | the message itself |
| always hidden | — | gateway events, processes, FIBs, gateway-internal addresses, platform versions, records of no org, other orgs |

Retention for the org view: a part of the raw 14 days (to decide). The org's
audit log and its own policy versions are shown beside it.

## Open

- TLS for the operator console and the org BFF (where the CA comes from); the
  BFF placed where org admins reach it through their tunnel would use the
  gateway CA their devices already trust. Until then the BFF's cookie is not
  `Secure` (it is, with `-tls-cert`)
- the org API is multi-tenant: one process for all orgs, or isolation per org
- portal / IdP logins in the org's view (ptauth would have to name the org)
- the org view's retention (a part of the raw 14 days) and quotas beyond a
  rate per minute
- recovery when an org lost every admin (an invitation works only for an org
  without admins)

## Order (all done)

1. Split the data model in `internal/policy`: frame vs contents, the merge
   and its validation (unit tested; ptproxy's document unchanged); drop the
   hand-set `fib` from create / update
2. org API with per-org stores; the one-time split of `policy.json`
3. ptagent fetches both and merges; ptctl drops org contents and the org
   endpoints
4. ptauth role `org` and user kinds
5. org BFF + org UI (log view, audit, policy); ptctl's UI becomes
   operator-only
6. support sessions
7. site links provisioned per org (WireGuard site-to-site first), gateway
   capacity reporting (`net.fibs`)
