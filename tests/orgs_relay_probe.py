#!/usr/bin/env python3
"""Two orgs on the encrypted relay at once, and back by same-port probes.

Run on the dev machine (it drives the lab over `ssh $LAB_HOST`, as root via
$LAB_SUDO): python3 tests/orgs_relay_probe.py

The lab: org lab.portti (alice, connector dc1 at 10.0.0.4, app1) and org
beta.portti (carol, connector dc2 at 10.0.0.5, app2), both with the app
"files" at 10.4.0.20 (the same address in both orgs' private nets) in
direct mode. The test

  0. saves the policy (top level and both orgs), allows the relay
     (wireguard.relay + files relay "encrypted" in both orgs);
  1. checks the relay table and the gateway's relay rules: one pair per
     org, apart (own ports, own labels);
  2. lets both settle on direct;
  3. blocks each device's UDP to its connector (pf in the device jail):
     both move to the relay; each reaches its own org's app through it;
     the gateway's inspecting data plane and ptproxy see none of it;
  4. keeps the block: both stay on the relay;
  5. lifts it: same-port probes bring both back to direct, the connectors
     follow; nothing goes through the relay any more;
  6. restores the saved policy (also when a step fails).
"""

import json
import sys
import time

from lab import J, Checks, api, console, top_level, sh, waitfor, app_state, connector_path, l4_reply, direct_only_hits, ptproxy_lines, block_udp, unblock_udp

ORGS = [  # login domain, device jail, its tunnel address, connector jail and address, app host name
    ("lab.portti", "alice", "10.2.0.3", "dc1", "10.0.0.4", "app1"),
    ("beta.portti", "carol", "10.2.1.3", "dc2", "10.0.0.5", "app2"),
]
RELAY = "10.0.0.2:41000"
C = Checks()
check = C.check
files_state = app_state
files_reply = l4_reply
block = block_udp
unblock = unblock_udp


def relay_stats() -> dict:
    try:
        return {p["name"]: p for p in json.loads(sh(f"cat {J}/ptgw/var/run/ptrelay/stats.json"))["pairs"]}
    except (ValueError, KeyError):
        return {}


def stats_rewritten() -> dict:
    """The relay counters at ptrelay's next rewrite of stats.json (every 10 s)."""
    f = f"{J}/ptgw/var/run/ptrelay/stats.json"
    m0 = sh(f"stat -f %m {f}").strip()
    waitfor(lambda: sh(f"stat -f %m {f}").strip() != m0, True, 25)
    return relay_stats()


def pairs_in_table() -> int:
    return len(json.loads(sh(f"cat {J}/ptgw/var/run/ptrelay/table.json") or "{}").get("pairs") or [])


def with_relay(org_pol: dict, allow: bool) -> dict:
    p = json.loads(json.dumps(org_pol))
    for a in p["private_apps"]:
        if a["name"] == "files":
            if allow:
                a["relay"] = "encrypted"
            else:
                a.pop("relay", None)
    return p


def main() -> int:
    # each org's admin changes its own org; the operator the top level
    cons = {dev: console(dev) for _, dev, *_ in ORGS}
    ids = [cons[dev].org for _, dev, *_ in ORGS]
    saved_top, top_etag = top_level()
    saved_org = {cons[dev].org: cons[dev].get("/policy")[1] for _, dev, *_ in ORGS}
    by_org = {c.org: c for c in cons.values()}
    try:
        run(ids, saved_top, top_etag, saved_org, by_org)
    finally:
        print("=== 6. restore the saved policy")
        for (_, dev, *_rest) in ORGS:
            unblock(dev)
        for oid, p in saved_org.items():
            check(f"restore org {oid}", 200, by_org[oid].call("PUT", by_org[oid].org_path("/policy"), p)[0])
        _, et = top_level()
        check("restore top level", 200, api("PUT", "/api/frame/top", saved_top, etag=et)[0])
        check("relay table empty again", True, waitfor(pairs_in_table, 0, 30) is not None)
        for c in cons.values():
            c.close()
    return C.summary()


def run(ids, saved_top, top_etag, saved_org, by_org):
    print("=== 0. allow the encrypted relay in both orgs")
    top = json.loads(json.dumps(saved_top))
    top["wireguard"]["relay"] = RELAY
    check("top level with wireguard.relay", 200, api("PUT", "/api/frame/top", top, etag=top_etag)[0])
    for oid in ids:
        check(f"org {oid}: files relay encrypted", 200, by_org[oid].call("PUT", by_org[oid].org_path("/policy"), with_relay(saved_org[oid], True))[0])

    print("=== 1. one relay pair per org, apart")
    t = {}
    for _ in range(20):
        t = json.loads(sh(f"cat {J}/ptgw/var/run/ptrelay/table.json") or "{}")
        if len(t.get("pairs") or []) == 2:
            break
        time.sleep(1)
    pairs = t.get("pairs") or []
    check("two pairs", 2, len(pairs))
    check("one per org", sorted(ids), sorted(p["org"] for p in pairs))
    ports = sorted(x for p in pairs for x in (p["device_port"], p["connector_port"]))
    check("four distinct ports", 4, len(set(ports)))
    # a pair's pf rules come once ptagent has observed both sides' endpoints
    for (oid, (_, _, _, con, _, _)) in zip(ids, ORGS):
        n = lambda: sh("jexec ptgw pfctl -a portti/pa -sr").count(f"ptpa:{oid}/relay:{con}")
        s = waitfor(n, 2, 60)
        check(f"gateway relay rules labelled for org {oid}", 2, n(), f"after {s}s")

    print("=== 2. both settle on direct (relay is a fallback only)")
    for (_, dev, *_rest) in ORGS:
        s = waitfor(lambda: files_state(dev), "direct", 120)
        check(f"{dev}: files direct", True, s is not None)

    print("=== 3. each device's UDP to its connector blocked: both to the relay")
    h0, z0, r0 = direct_only_hits(), ptproxy_lines(), relay_stats()
    for (_, dev, _, _, con_addr, _) in ORGS:
        block(dev, con_addr)
    for (_, dev, addr, con, _, app) in ORGS:
        s = waitfor(lambda: files_state(dev), "relay", 90)
        check(f"{dev}: files on the relay", True, s is not None)
        print(f"     after {s}s")
        out = files_reply(dev)
        check(f"{dev}: its own org's app through the relay (on {app}, sees {addr})", True, f"on {app}" in out and f"you are {addr}" in out)
    r1 = stats_rewritten()
    for (_, dev, addr, con, _, _) in ORGS:
        name = next((n for n in r1 if n.startswith(f"{dev} ") and n.endswith(con)), None)
        moved = name is not None and r1[name]["to_connector"] > r0.get(name, {}).get("to_connector", 0)
        check(f"{dev}: the relay carried its pair ({name})", True, moved)
    check("gateway's direct-only refusals untouched", h0, direct_only_hits())
    check("ptproxy saw none of it", z0, ptproxy_lines())
    for (oid, (_, dev, _, con, _, _)) in zip(ids, ORGS):
        st, ds, _ = by_org[oid].get("/direct/status")
        got = [(p["user"], p["connector"], p["status"]) for p in ds.get("pairs", [])]
        check(f"org {oid} status: only its pair, on the relay", [(dev, con, "relay")], got)

    print("=== 4. block kept: both stay on the relay")
    time.sleep(30)  # the point: a block that lasts keeps them on the relay
    for (_, dev, *_rest) in ORGS:
        check(f"{dev}: still on the relay 30 s later", "relay", files_state(dev))

    print("=== 5. block lifted: probes bring both back to direct, connectors follow")
    for (_, dev, *_rest) in ORGS:
        unblock(dev)
    for (_, dev, addr, con, _, app) in ORGS:
        s = waitfor(lambda: files_state(dev), "direct", 120)
        check(f"{dev}: back to direct", True, s is not None)
        print(f"     after {s}s")
        c = waitfor(lambda: connector_path(con), "direct", 90)
        check(f"{con}: follows to direct", True, c is not None)
        out = files_reply(dev)
        check(f"{dev}: own app direct, end to end", True, f"on {app}" in out and f"you are {addr}" in out)
    r2 = stats_rewritten()
    r3 = stats_rewritten()
    check("relay carries nothing any more", {n: p["to_connector"] for n, p in r2.items()}, {n: p["to_connector"] for n, p in r3.items()})


if __name__ == "__main__":
    sys.exit(main())
