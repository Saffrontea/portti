# Verification and measurement records

Moved out of the docs: what was checked live, measured, or fixed, and when.

## Lab network

Verified: alice reaches 10.1.0.1 only; 10.0.0.1, 8.8.8.8 and the host's LAN unreachable.

## ptproxy

Measured 2026-12-22: ptproxy one-file change 70 s → 26 s (test 32 s skipped, no sleep), nothing changed 0.4 s,
sync 1.3 s → 0.35 s. The host clock had drifted 37 h behind (ntpd had exited on its panic threshold after a
VM suspend; `tinker panic 0` is in `/etc/ntp.conf` now). Synced sources looked newer than every build
output, so cargo rebuilt them on every run.

## HTTP/2 and KTLS (`src/inspect.rs`, `src/ktls.rs`)

- Verified: defaults → 1.3/1.3, ktls off/off; client 1.2 → client tx+rx; both capped 1.2 → tx+rx both (8 MiB);
  client full → tx+rx on 1.3 + experimental event.
- Verified: h2 ×3 on one connection (google, `upstream_http: h2`), h1 keep-alive (freebsd.org is h1-only),
  8 MiB h2 download, h2 block page, explicit CONNECT; all with `ktls: tx+rx` on both sides; 60/60 mixed h1/h2.
  One earlier h1 failure left no ptproxy log line and did not reproduce.
- Re-verified with nbtls: h2 ×3 one connection, h1 keep-alive, h2 block page, 8 MiB h2, explicit CONNECT,
  bad upstream cert → 502 ("certificate verify failed"), KTLS tx+rx both sides, 60/60 mixed.

## URL categories (`catdb`, `src/urlfilter.rs`)

- **Live** (2026-12-21; ptctl, ptagent, ptproxy and ptquery deployed; UT1 feed uploaded, version
  `83459f094f6e6a56`, built in ptctl in 13 s):
  - Temporary rules on the lab org: block gambling except `www.pokerstars.com/help*`, warn games, warn finance
    with finance on TLS bypass.
  - From alice (transparent; the lab's upstream DNS refuses most gambling and finance names, so those went to
    192.0.2.1 via `--resolve` and never left the gateway):
    - plain and inspected gambling: 403;
    - the `/help` exception: allowed;
    - warn on epicgames over plain and inspected TLS: page → forged / other-host continue refused → continue
      303 → through (`warn: continued`);
    - finance on TLS bypass: refused at SNI (`warn: unshowable`).
  - ptagent held only the 3 tries the policy named (3 MB, heap); ptquery counts warn as `enforced`.
  - The policy was restored to v149's content (now v153); `catdb/` on ptgw is gone again. The feed and database
    stay in ptctl.

## Orgs (tenants) and groups

- **Live 2026-12-17** (one org, FIB 0: the host has `net.fibs=1`): v112 rewritten as v113 — org
  `of35fa904473f` "portti lab", login domain `lab.portti`, tunnel `pt1` `10.2.0.0/24` port 51830, user ids kept;
  old `wg0` and `wg.key` removed on ptgw; alice and dc1 reinstalled with `--org-id` and re-enrolled
  (alice `10.2.0.3`, dc1 `10.2.0.2`). Verified: gateway ping and per-device DNS on the org's gateway, wiki
  (L7) 200, db (L4, SNAT to 10.2.0.1), files direct P2P (both sides `direct`), web 200 / path block 403;
  from corp (no org) anonymous and bare `bob` → 407, `bob@lab.portti` → allowed, github → 403 by the org's
  `sales-no-github`; console login `alice@lab.portti` → own org 200, `/api/orgs` `/api/policy` other org 403,
  bob (not admin) 403, wrong password 401; with corp `10.1.0.0/24` as site `hq`, anonymous corp traffic
  was the org's (`org` set, no user) and bare `bob` worked; site removed again (live v118, corp → 407).
- **Live 2026-12-17, FIBs and two orgs** (steps 4–5): `net.fibs=4` on the host (`/boot/loader.conf`) and in ptgw
  (`ptgw:/etc/sysctl.conf`: a vnet has its own count). Org `of35fa904473f` moved to FIB 1
  (`PUT /api/orgs/{org} {"fib":1}`); org Beta `o022ee48031c2` (login domain `beta.portti`) created by the API:
  FIB 2, `pt2` `10.2.1.0/24` port 51831. `setup-org2-lab.sh`: bridge3 with the **same** `10.4.0.0/24`, dc2
  (connector, `lab/jails/dc/dc2/pf.conf`), app2 (`10.4.0.10`, `10.4.0.20`), carol (Beta's device, `10.1.0.11`).
- Verified: alice → wiki/db/files = app1, carol → the same names and addresses = app2 (L7 via ptproxy's broker
  with `SO_SETFIB`, L4 through pf, direct P2P); DNS per org; carol ↛ Acme's gateway/DNS/devices and
  alice ↛ Beta's; ptgw FIB 0 reaches neither app, FIB 1 app1, FIB 2 app2; logs carry each org. The wg
  underlay keeps working with the tunnel interface in the org's FIB, also when created there (boot order).
  Two fixes found live: route(8) takes the table as a trailing `-fib N`; and in an org's FIB the gateway's
  own addresses need host routes via lo0 — otherwise a packet pf rdr's to ptproxy (`10.1.0.1:3129`, an
  address of another interface) is not taken as local there, is forwarded out by the default route, NATed,
  and reaches ptproxy from `10.0.0.2` (ptagent mirrors FIB 0's lo0 host routes into every org FIB). ptagent now
  syncs routes from the tables themselves (FIB 0: static routes via an org tunnel; org FIBs: all static).

## Identity, login portal & ptauth

- Verified 2026-12-14: a capture on ptgw's ext side during portal login, Basic auth and an enrollment
  relay saw only UDP 51821, no TCP 8080/8443.

## WireGuard devices (`cmd/ptagent/wg.go`, `cmd/ptctl/enroll.go`, `client/core/src/device.rs`)

- Live 2026-12-14: alice enrolled (`10.2.0.2`) → access log `user=alice channel=wg`; spoofing `10.2.0.2` on
  corp is dropped by pf (`pf:wg-spoof`) and never reaches ptproxy; with `ip_bound` off the bare corp
  address is anonymous (explicit → 407) while Basic credentials still work. Live policy v26.

## Identity levels, token exchange & ptclient ("log in only when needed")

    Live 2026-12-14 in alice: same key and device, tunnel re-established in userspace, handshake with ptgw's
    kernel wg0, HTTP/inspected HTTPS 200, access log `alice channel=wg`; 50 MB download through ptproxy
    ~26–28 MB/s vs ~36 MB/s with kernel wg (same host, inspection in the path). alice runs kernel wg
    again. Needs `/dev/tun*` in the jail: devfs ruleset `devfsrules_alice=11` (`/etc/devfs.rules`,
    `devfs_ruleset = 11` in `/etc/jail.conf.d/alice.conf`; backups `/root/*.bak-20261214`).
    Daemons are built with the feature (`target/daemons`), the CLI's static lib without. Address and default route are
    `net::NetConfig` (FreeBSD: ifconfig/route). `tunnel_ops::TunnelOps` (`keygen/apply/reapply/down/status`)
    is the privileged surface: `LocalTunnel` in-process (what netd runs) or `NetdTunnel` over IPC.
- Live 2026-12-14 (alice): netd root / agent `_portti`; `_portti` cannot read `wg.key`; `nobody` can reach
  neither socket; enroll/login/logout through the agent with events (`ptclient watch`); jail restart →
  netd re-applies the tunnel, agent back; the "login only when needed" suite passes through the agent
  (policy restored after, now v36 = v32 content). One earlier run right after a jail restart saw
  inspected `www.freebsd.org` never reach ptproxy (curl 000) while other hosts worked; not reproduced
  since (curl tries IPv6 first, which has no route, then IPv4). Likely cold DNS: after flushing
  `freebsd.org` from ptgw's unbound, the first lookup of the GeoDNS chain (`web.geo.freebsd.org`) took
  5.03 s (resolver timeout), later ones 0.02 s; a failed upstream answer cached as SERVFAIL for a while
  would fail every lookup in that window without reaching ptproxy. Not proven (no unbound log at that
  time); `prefetch`/`serve-expired` in unbound would soften it.

## Private Access (in progress; `setup-pa-lab.sh`, `lab/jails/dc/`)

- Verified 2026-12-14 (step 1): dc1 enrolled as `10.2.0.2`; ptgw → app1 HTTP and TCP through the tunnel
  (app sees `10.2.0.1`); nothing reaches dc1 from outside. alice → app1 is still refused (broker floor):
  inspect mode is step 2, direct mode step 3.
- Verified 2026-12-14 (step 2), alice (eng): `http://wiki.corp/` 200 via ptproxy (app sees `10.2.0.1`,
  log `app:wiki`), `nc 10.4.0.10 5432` through pf with alice's tunnel address kept (fw log `app:db`);
  refused: direct-only app (L4 pf `app:files:direct-only`, HTTP 403), non-app private address (HTTP
  `private:not-an-app`, L4 `pf:wg-internal`), and after changing the apps to other users/groups both L7
  (403 `app:wiki`) and L4. Live policy v41 has wiki (inspect, eng), db (inspect, alice), files (direct).
  Firewall lines: `GET /api/logs?type=fw`.
- Verified 2026-12-14 (alice ⇄ dc1 through ptgw's NAT, dc1 with no inbound rule): handshake; `nc
  10.4.0.20 5432` and HTTP direct, app sees alice's `10.2.0.3`; inspect apps still via ptgw (L4 SNATed
  `10.2.0.1`, wiki via ptproxy); ptgw's direct-only counter and ptproxy untouched. Failure: underlay to
  dc1 removed → unreachable, gateway counter unchanged, ptproxy nothing; alice removed from the app →
  no peer, traffic to the gateway refused by the direct-only rule (counter +1). Live policy v52.
- Verified 2026-12-14 (relay-test.sh): relay allowed but direct works → stays direct; alice's
  underlay to dc1 removed → session stale, moved to the relay after 183 s, db reached end to end (app
  sees `10.2.0.3`), ptrelay "carrying traffic", direct-only counter and ptproxy untouched, admin status
  `relay`; relay withdrawn → back to direct, table empty; no relay + broken → admin status `down`
  after 182 s, app unreachable, gateway untouched; restored → `direct`.
- Liveness = round trip: netd pings the peer's tunnel address every 2 s through the tunnel (raw ICMP;
  direct peers carry `tunnel_ip`, devices get the connector's /32 so the ping takes the direct peer,
  connectors pass `ptpeer:heartbeat` echo from allowed devices). A path is dead after 15 s without a
  reply. Keepalives (5 s) only keep NAT/pf state: received bytes are one-way evidence — a first
  version used them and called a half-broken path (dc1 → alice only) alive.
- Verified 2026-12-14 (ux-test.sh ALL OK): relay allowed + p2p broken → relay after 16 s (was 183 s),
  end to end, gateway untouched, admin `relay` 2 s later; relay withdrawn → direct 1 s; no relay +
  broken → `unreachable (p2p_failed_no_relay)` after 15 s, admin `down`, gateway untouched; restored →
  direct. Test pitfall: FreeBSD wg caches the route per peer — deleting the host route alone does not
  break the path; re-set the peer endpoint too.
- Verified 2026-12-14 (probe-test.sh ALL OK): relay allowed; alice's UDP to/from dc1 blocked with pf
  in alice → relay after 15 s, app through the relay, still on the relay 30 s later (probes
  unanswered), dc1 on the relay too; block lifted → direct after 2 s, dc1 followed 3 s later, app
  direct end to end, relay counters frozen, gateway data plane untouched.
- Bugs found and fixed while doing that (2026-12-14):
  - **Deadlock between roaming and reporting**: if the connector moved to the relay first, the device's
    WireGuard roamed there while its own decision stayed "direct": it never probed, and it reported
    "relay" (actual endpoint), so the connector waited forever for a "direct" report. Now a device
    adopts a roamed relay (not within 15 s of choosing direct itself) and reports its *decision*;
    status still shows the actual path. This, not the backend, was the "sometimes it never returns".
  - Return decision needed a pong ≤ 6 s old *at tick time*; ticks can be late (GotaTun UAPI took 3.3 s
    once): now any pong after leaving direct, ≤ 20 s old. Pings have their own 2 s thread.
  - netd takes an exclusive lock on its state dir (a second netd refuses to start).
  - Probe counters in `ptclient device` (`probes: … pings sent / answered / pongs accepted / refused,
    targets`): one run shows where it stops. That is how the deadlock was found, after too many long
    "does it fail sometimes" runs (also: a stale `probe.rs` left by tar broke the remote build, so some
    runs tested old binaries — sources now go with `sync-src.sh`, rsync --delete; rsync installed
    on the host with pkg).
  - Verified: one focused run each (`one.sh`): kernel back to direct 2 s after the block lifted,
    GotaTun 4 s, both pinging while on the relay.
- Verified 2026-12-14 (`dns-check.sh`, drill): alice via 10.2.0.1 → wiki.corp 10.4.0.10,
  files.corp 10.4.0.20, login.portti; dc1 (connector) and alice via corp 10.1.0.1 → NXDOMAIN; other
  names resolve; `curl http://wiki.corp/` 200; from scratch (no generated file) ptagent restarted
  unbound and 10.2.0.1 answered within 10 s.

## CA (for TLS inspection)

Verified: leaf signed by the gateway CA verifies in alice; a sub-CA under it fails (`path length constraint exceeded`).
`neverssl.com` is unreachable even from the host (outside issue, not ptproxy).

## Login portal setup

Live-verified 2026-12-14 from alice (transparent + explicit): portal over transparent TLS, device-owner refusal,
Basic token, unauthenticated → portal → login → online (HTTP + inspected HTTPS), refresh, logout.

## Records that were written inline in the docs

- **ptproxy — middleware e2e**: Verified 2026-12-20: none 12/12, all 20/20 (plain + inspected: via, request-id = record id, nosniff, TRACE 405 + record, hop-by-hop stripped).
- **ptproxy — DLP e2e**: Verified 2026-12-21: dlp 31/31 (plain + inspected h2, 6 MiB upload with the card at 5 MiB: 403, the origin got the 5 MiB before it and never the number, `released` < the card's offset, upstream `ended_by: proxy`; monitor, urlencoded, my number, keyword, Japanese regex, gzip refused, allow exemption, scope, no matched text in the log), nodlp 6/6; `e2e/middleware.sh` none/all still ALL OK.
- **identity — WireGuard devices**: (The earlier shell `portti-device` was replaced 2026-12-14: alice re-enrolled as `10.2.0.3`, old `10.2.0.2` removed, policy v32; down/up and a jail restart verified.)
- **private access — UDP apps**: Verified 2026-12-22 with a temporary udp app (443 + 9999).
- **URL categories — entries/diff API**: Measured 2026-12-23 on the dev machine, real UT1: a page 0.01–0.1 ms; adult (4.6M entries) diff 0.14 s per request.
- **URL categories — e2e**: Verified 2026-12-21: 30/30 — category block, merged UT1 list, site alias, recategorize, except by path (plain and inside an inspected CONNECT), warn page → forged / other-host continue refused → continue 303 → through; warn inside inspected TLS; warn on a TLS-bypass category refused at CONNECT; re-warn after `warn_ttl`; fail-closed without the database. `e2e/dlp.sh dlp` and `e2e/middleware.sh none` are still ALL OK.
- **URL categories — real feed (UT1)**: **Real feed** (UT1 of 2026-12-20, 27 MB gz, build jail, measured 2026-12-21): - 5.8M hosts; build 14 s; no unmapped lists after `ai`, `dynamic_dns` and `fakenews` were added. - Peak RSS 312 MB in the build jail, 251 MB on the dev machine (Linux). It was 376 / 334 MB before the feed was streamed and the builder's buffers were sized from exact bounds. - Most of what is left is the keys themselves: about 140 MB (the `domains` lists total 146 MB), held until the union is built. - Tries 137 MB in all: `uncategorized` (the union) 61 MB, `adult` 54 MB, phishing and malware 6 MB each, the rest under 3 MB. - A gateway only holds what its policy names. In the build jail the budget picked mmap. - Lookups checked: pornhub.com adult, pokerstars gambling, chat.openai.com ai, duckdns.org dynamic_dns, google uncategorized, lemonde news, steampowered games, bnpparibas finance.
- **URL categories — order with ptagent**: Both gaps were seen live before these fixes (9 ms and 3 ms, measured with ptquery: no traffic hit them). Both are covered now:
- **orgs — relay and probes (tests/orgs_relay_probe.py): ALL OK 2026-12-17**: ; ALL OK 2026-12-17):
- **orgs — both orgs e2e + IDOR (tests/orgs_e2e_idor.py): 89/89 ALL OK 2026-12-17**: ; 89/89 ALL OK 2026-12-17):
- **orgs — devfs rulesets: fixed 2026-12-17 (nested includes)**: **devfs rulesets** (fixed 2026-12-17):
