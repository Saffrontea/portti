# Private Access

Status: in progress. Lab: `lab/setup-pa-lab.sh`, `lab/setup-org2-lab.sh`, `lab/jails/dc/`.

Apps in private networks, reached over WireGuard. Per app the admin chooses `inspect` (through the
gateway: L7 by ptproxy, L4 by pf) or `direct` (peer-to-peer device ⇄ connector, routes distributed by
the control plane). A `direct` app never silently falls back to the central data plane: it fails
visibly, or uses an encrypted UDP relay only if the app explicitly allows one.

- Lab: bridge2 `10.4.0.0/24` ("data center", no host IP); `dc1` = app connector (`10.0.0.4` on bridge0,
  `10.4.0.1` inside; forwarding, NAT, pf with **no inbound rule at all**); `app1` `10.4.0.10` runs
  `lab/jails/dc/appsrv` (HTTP :80 "wiki", TCP :5432 line echo "db").
- **Connector** = the client stack (portti-netd + portti-agent) enrolled with a connector code:
  `POST /api/orgs/{org}/connectors/{name}/enroll {"routes":["10.4.0.0/24"]}` (org admin) → `ptclient enroll CODE` in dc1,
  through the gateway's **public portal** (`ptproxy --portal-listen 10.0.0.2:443`: only the portal answers
  there, nothing is proxied). The answer keeps the connector's own default route (`default_route:false`,
  allowed IPs = the org's tunnel net) and points it at `connector_host:<org port>`. It only
  ever connects outward (keepalive), so the gateway's packets come back as replies.
- An org's `connectors: [{name, ip, wg_key, routes}]` (ip in the org's tunnel net, key unique across all
  devices and connectors, routes not overlapping any tunnel net nor, within one FIB, another org's
  routes; re-enrolling a name replaces key and address); a connector carries no user identity. ptagent
  makes it a peer of the org's tunnel with allowed IPs = its address + routes and routes those networks
  via that interface in the org's FIB. `GET/DELETE /api/orgs/{org}/connectors[/{name}]`.
- **Apps** (policy `private_apps`, Go `internal/policy/apps.go` ⇄ Rust `src/apps.rs`):
  `{"name","hosts"?,"addrs","ports","proto"?(tcp),"connector","mode":"inspect"|"direct","users"?,"groups"?,"require"?}`.
  addrs must lie inside the connector's routes; `hosts` (exact names) need exactly one /32 (the gateway
  dials it without DNS); `require:"user"` only if every port is HTTP(S) in inspect mode (L4 sees devices).
  Access: users/groups as in rules (both empty = any identified device owner), never anonymous.
  Apps may share an address: a connection is decided by the apps serving its proto/port there
  (any of them allowing), else refused by the first app at that address (`app:<first>:port`) —
  as pf does at L4 (one pass rule per app). ptctl's `/policy/test` (`&proto=tcp|udp`, `&port=`)
  answers the same, `private:not-an-app` included.
- **UDP** to apps (`proto:"udp"`) is always L4, whatever the port: `lab/jails/ptgw/etc/pf.conf` does not rdr
  UDP 443 to internal networks into ptproxy's QUIC (`no rdr … to $internal port 443`, in the main
  ruleset: translation rules inside an anchor are not final, rdr has no `quick`), so pf passes it
  in anchor `portti/pa` for the allowed devices like any other port, and refuses the rest with
  `block return` (a browser falls back to TCP at once). ptproxy refuses QUIC to any private
  address should one reach it; the broker never dials private UDP, and inspected connections to
  a private app never try h3 upstream.
- **inspect, L7** (tcp 80/443): rdr → ptproxy; a host that is an app (name or address) is decided by the
  app (`app:<name>`, `:port`, `:anonymous`, `:direct-only`), not by the general rules; a private literal
  that is no app is refused (`private:not-an-app`). The broker reads the apps from the policy file itself
  (re-read on change) and dials a private address only for an inspect app's HTTP(S) port — the
  sandboxed worker cannot widen that. Nor does the worker say whose app it is: it shows the broker the
  client's socket (one accepted on a proxy listener) and the ptauth access token behind a login, and the
  broker decides the org and person itself (client address, token verified with ptauth's keys and bound to
  that client's channel, `Policy::who_proven`) and checks the app's access list again. A worker taken over can
  act as a client connected through it, never reach another org's app for nobody of that org. QUIC flows
  show no socket: public dials only.
- **inspect, L4** (other ports): ptagent compiles anchor `portti/pa` (before ptgw's internal-network
  blocks): pass from the allowed devices' tunnel addresses to the app's addrs/ports (source address kept,
  `ptpa:<name>`); **direct** apps get an explicit `block return … label "ptpa:<name>:direct-only"`, so the
  gateway's data plane never carries them. pflog lines are attributed by label (`pfctl -a A -sr`) — this
  also fixed `portti/fw` attribution, which had assumed one pf rule per compiled line (pf expands lists).
- Lab DNS: `wiki.corp → 10.4.0.10` in ptgw's unbound (later from policy).
- **direct (peer-to-peer)**, step 3. An address is either inspected or direct (WireGuard picks peers by
  address, not port: a direct /32 would otherwise pull inspect traffic past the gateway) — enforced.
  - Coordinator = ptctl, fed by the gateway: ptagent reports what ptgw observes — each peer's wg endpoint,
    and, ptgw being the NAT in front of corp, the **NAT mapping of a device's flow to a connector**
    (read back from `pfctl -ss`, key `<device key>|<connector key>`). Policy `wireguard.nat_inside`/
    `nat_public` describe that NAT (fallback guess = public address, same port). No static-port: an
    attempt at it never matched in an anchor here (not root-caused) and a stale first mapping pinned
    the flow anyway; using the NAT's own mapping works for any port behaviour.
  - Pull: devices and connectors `GET https://login.portti/v1/device/config` (agent loop every 30 s,
    `ptclient sync` now) **through the tunnel** (the portal name is resolved to the gateway's tunnel
    address, TLS still verified for the name) so ptproxy knows the requester's channel (devices; a
    connector's channel is accepted for this request only) and relays to ptctl `GET /api/device-config`
    with the gateway's agent token + `X-Portti-Channel`. Device: peers = connectors of the direct apps its
    owner may use (allowed IPs = those apps' addresses). Connector: peers = those devices (/32, endpoint =
    NAT mapping) + per-device rules.
  - netd applies it with one `wg setconf` (gateway peer + direct peers with a known endpoint), keeps
    the interface's listen port (a new random port on every apply had made endpoints chase each other),
    host routes to direct peers' endpoints via the underlay gateway (the default route is the tunnel),
    and on a connector the per-device pf rules in anchor `portti/peers` (dc1's static pf now trusts only
    the gateway's tunnel address `10.2.0.1` from the tunnel: inspect L4 is SNATed to it by ptgw, so
    connectors always answer inspect traffic through the gateway).
  - ptgw: underlay pass `ptpa:p2p:<connector>` for the device's UDP to the connector endpoint (normal NAT).
    ptagent re-applies its anchors only when peers' endpoints change, not when NAT mappings come and go.
  - **No implicit fallback**: no handshake = the direct app is unreachable; the gateway never carries it
    (packets that reach ptgw for a direct app hit `ptpa:<app>:direct-only`). Encrypted relay: not built.
  - Test pitfall: `pfctl -s labels` does not include anchor rules — counting the direct-only refusal
    must use `pfctl -a portti/pa -sr -v` (an earlier check that used labels was vacuous).
- **Encrypted relay (explicit only)** and **path visibility**.
  - Policy: `wireguard.relay: "10.0.0.2:41000"` (address + first port) and, per direct app,
    `relay: "encrypted"`. All direct apps of one connector must agree (one WireGuard peer carries them
    all); inspect apps cannot have it. Without it nothing changes: no fallback, the app is down.
  - `ptrelay` (ptgw, `nobody`, `ptctl/cmd/ptrelay`): two UDP ports per device ⇄ connector pair, in one of 256
    slots (device side first+2·slot, connector side +1). The slot is a hash of (org, device key, connector
    key) with linear probing, so pairs coming and going leave the others' ports alone (only a collision run
    shifts). It holds no keys: it moves WireGuard ciphertext only, and only between
    the two endpoints the gateway itself observed for those keys (authenticated wg sessions); anything
    else is dropped. Table written by ptagent (`/var/run/ptrelay/table.json`, from policy + endpoints),
    counters in `stats.json`. pf (`portti/pa`): each side may reach only its own port from its observed
    address (`ptpa:relay:<connector>`).
  - Who decides: the device (netd). Direct first; if no handshake within 20 s of trying, or the session
    is stale (no handshake for 180 s), and the peer has a relay → relay. Back to direct when the direct
    candidate changes or the admin withdraws the relay. Connectors never choose: they answer where ptctl
    says (the device's reported path), because their pf only lets back what they sent to.
  - Reports: each pull is `POST /v1/device/config` with `{peers: {key: {path, up, handshake_age,
    endpoint}}}` (portal relays body + channel; ptctl keeps it 2 min). A switch is reported at once so the
    connector follows. Admin: `GET /api/orgs/{org}/direct/status` → per pair `direct | relay | down | unknown`, with
    both sides' views. Device: `ptclient device` prints a `direct:` line per peer.
  - (Superseded below: failover no longer waits for handshake staleness.)
- **Per-app status, notifications, round-trip heartbeats** (UX step).
  - Paths: both ends detect; device leads (to relay if allowed, back when the candidate changes or the
    relay is withdrawn); a connector also moves to the relay on its own or when told, and returns only
    on a device "direct" report newer than its move (`path_at`; assumes synced clocks). Status follows
    the endpoint WireGuard actually uses (it roams when the other side moved first).
  - Per app (`ptclient apps`, agent `apps`): `inspected | direct | relay | connecting | unreachable`
    with a reason (`tunnel_down, connector_not_seen, trying_direct, trying_relay, p2p_failed_no_relay,
    relay_failed`); the device config now lists the owner's apps. The agent checks every 3 s, emits an
    `app` event per change (`ptclient watch` prints it in words) and reports to ptctl at once.
  - Fixed on the way: IPC client reported "unavailable" instead of "denied" when the server refused and
    closed before the request was written (EPIPE): it now reads the waiting answer first.
  - Still open: one relay; clocks assumed in sync (connector return rule).
- **Return from the relay: same-port probes** (`client/core/src/probe/`), kernel data path kept.
  - While a peer is on the relay, netd sends a probe every 2 s to its direct candidate **from
    WireGuard's own listen port** (raw UDP socket): NATs and firewalls treat it exactly like the
    tunnel's packets. Answers arrive at WireGuard's port; wg drops them, netd reads them with BPF
    (filter: IPv4/UDP, not a later fragment, dst port = wg port, payload starts with `Z` — tunnel data
    is never copied up). Both ends probe, so both packet filters open (hole punching), no timing from
    the control plane. Every netd answers pings on the interface towards each relay-capable peer.
  - Format `ZLP1 | kind | sender key | nonce | mac(16)`; mac = HMAC-SHA256 with a key from
    X25519(own private, peer public) — derived from the WireGuard keys, nothing new to distribute.
    Pongs count only for a nonce we sent < 10 s ago.
  - A device goes back to direct only when the direct path answered after it left it (≤ 6 s old); a new
    candidate alone no longer counts (platforms without probes keep the candidate rule). The connector
    follows the device's report; meanwhile WireGuard roams to the direct source anyway.
  - Host change: dc1's jail needs `/dev/bpf` → devfs ruleset `devfsrules_dc1=12` (jail_vnet + bpf) in
    /etc/devfs.rules and `devfs_ruleset = 12` in /etc/jail.conf.d/dc1.conf (backups in /root, applied
    live). alice's ruleset already showed bpf.
  - Test pitfall: a pf `block out` after `pass all` does not stop replies — the peer's inbound packets
    create states that pass them; block both directions (an earlier run "flapped" because of this).
- **Probes per OS / backend** (`client/core/src/probe/`): format, keys and decisions shared; only
  sending/receiving differs (`ProbeIo`; the heartbeat's ICMP socket calls likewise, `heartbeat::sys`).
  | where | out | in | status |
  |---|---|---|---|
  | FreeBSD kernel wg | raw UDP from wg's port | BPF (kernel filter) | live-tested |
  | GotaTun (macOS/iOS/Android/any userspace) | wg's own socket | same socket (wrapped `UdpTransportFactory` takes `Z` datagrams) | live-tested on FreeBSD |
  | Linux kernel wg | raw UDP (`PORTTI_PROBE_FWMARK` for wg-quick setups) | AF_PACKET + `SO_ATTACH_FILTER` | builds and unit-tested here; not run as root |
  | macOS kernel (n/a: no kernel wg) | same BSD code | BPF `/dev/bpfN` (int32 alignment) | type-checked for aarch64-apple-darwin only |
  | Windows wireguard-nt | raw UDP | raw IP + `SIO_RCVALL` (no kernel filter) | type-checked for x86_64-pc-windows-gnu only |
  The interface towards a peer is found with a connected UDP socket + getifaddrs (no `route` parsing).
  Cross type-checking uses a small crate that compiles the per-OS files against the real libc /
  windows-sys (the whole core cannot be cross-checked: ring builds C).
- **App names from the policy (DNS)**: an app's `hosts` (direct apps too, e.g. `files.corp`) are
  answered by ptgw's resolver **on the tunnel address only, per device**: `ptctl/internal/dnsconf`
  compiles the policy into unbound views — one per WireGuard device's tunnel address with the names
  of the apps its owner may use; every app name is `always_nxdomain` for anyone else (corp addresses,
  connectors, devices without the right). The identity is the tunnel address (WireGuard + antispoof),
  never a bare corp IP. ptagent writes `/var/unbound/conf.d/portti-apps.conf`; `reload` when only data
  changed, `service local_unbound restart` when the listening addresses changed (unbound's reload
  does not open new ones — first deploy left 10.2.0.1 unanswered and alice without DNS until
  restarted). The hand-written `wiki.corp` is gone from `unbound-portti.conf`.
  - Devices: the device config carries `dns` (= policy `wireguard.dns`, now `10.2.0.1`); netd points
    resolv.conf at it while the tunnel is up and puts the previous file back on down
    (`prev-resolv.conf`; systems with a resolver manager need their own `NetConfig::set_dns`).
    Connectors keep their own resolver. ptgw pf: tunnel → `$wg_gw` port 53.
  - The gateway sees which names a device asks: DNS is control path, unlike direct-mode traffic.
- rc fix: with `daemon -p` a restart could fail ("process already running") while the old supervisor
  still held the pidfile; all our rc scripts now wait for it (`portti_wait_supervisor`). This was the
  earlier unexplained "ptctl not started after deploy".

Roadmap: GotaTun behind `wg::Backend` (macOS/iOS/Android), Windows (wireguard-nt, named pipes), a real
UI over the agent, MFA levels (`acr`), federation
(SAML/OIDC as subject verifiers behind `login.portti/sso/*`) and SCIM provisioning into the ptctl directory.
