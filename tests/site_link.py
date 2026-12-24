#!/usr/bin/env python3
"""Live: an org's site-to-site link (a wg site, docs/org-plane.md step 7), and the
gateways' capacity.

Run on the dev machine: python3 tests/site_link.py (after setup-site-lab.sh).

  1. alice (admin of lab.portti) issues a site code for "branch" (10.5.1.0/24);
     site1 enrolls with its own key, the link comes up
  2. traffic from the site's network is lab.portti's: its org rule blocks
     www.freebsd.org/security/advisories/ (beta.portti has no such rule), the
     gateway's record names the org, alice's log view shows it, carol's not
  3. another org cannot claim the site's networks; another key (alice's
     device) cannot bring them
  4. capacity: the gateway reports net.fibs; an org beyond it is refused,
     leaving nothing behind
  5. the site removed: the link and its routes go from the gateway
"""
import json
import sys
import time

from lab import J, Checks, api, console, sh, waitfor

C = Checks()
SITE, NET, LAN = "branch", "10.5.1.0/24", "10.5.1.1"


_addr: dict[str, str] = {}


def http_from(jail: str, src: str, host: str, path: str) -> str:
    # the name is looked up on the host, once: the test is about where the packets come from
    for _ in range(5):
        if host in _addr:
            break
        ip = sh(f"drill -Q {host} A | grep -v '[a-z]' | head -1").strip()  # the addresses (CNAMEs have letters)
        if ip:
            _addr[host] = ip
        else:
            time.sleep(1)
    ip = _addr.get(host)
    if not ip:
        return f"no address for {host}"
    req = f"GET {path} HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n"
    return sh(f"printf '{req}' | jexec {jail} nc -s {src} -w 10 {ip} 80 2>&1 | head -1").strip()


def records(src: str, since_ms: int):
    out = sh(f"tail -4000 {J}/ptgw/var/log/ptproxy.log | grep '\"client_addr\":\"{src}\"' | grep '\"kind\":\"request\"'")
    return [r for r in (json.loads(l) for l in out.splitlines() if l.startswith("{")) if r.get("ts_ms", 0) >= since_ms]


def main() -> int:
    alice, carol = console("alice"), console("carol")
    lab_org = alice.org
    created = []
    try:
        print("=== 1. the link")
        alice.call("DELETE", alice.org_path(f"/sites/{SITE}"))  # from an earlier run
        st, res, _ = alice.call("POST", alice.org_path(f"/sites/{SITE}/enroll"), {"sources": [NET]})
        C.check("site code", 201, st)
        out = sh(f"jexec site1 portti-site enroll {res.get('code', 'x')} 2>&1").strip()
        C.check("site1 enrolls", True, f"site {SITE} of org {lab_org}" in out, out[-120:])
        up = waitfor(lambda: sh(f"jexec site1 ping -q -c1 -t2 -S {LAN} 10.2.0.1 >/dev/null 2>&1 && echo up").strip(), "up", 30)
        C.check("the site's network reaches its org's gateway address", True, up is not None)
        st, sites, _ = alice.get("/sites")
        mine = [s for s in sites if s["name"] == SITE] if isinstance(sites, list) else []
        C.check("the site is the org's (its contents)", (1, False, [NET]), (len(mine), mine[0]["operator"] if mine else None, mine[0]["sources"] if mine else None))
        st, f, _ = api("GET", "/api/frame")
        C.check("the operator's frame holds no wg site", False, any(s.get("kind") == "wg" for o in f["orgs"] for s in o.get("sites", [])))
        peers = sh("jexec ptgw wg show pt1 allowed-ips")
        C.check("the gateway takes the site's network from that key only", True, NET in peers)

        print("=== 2. its traffic is the org's")
        t0 = int(time.time() * 1000)
        first = http_from("site1", LAN, "www.freebsd.org", "/security/advisories/")
        C.check("lab.portti's rule blocks advisories for the site", True, " 403 " in first or " 302 " in first, first)
        ok = http_from("site1", LAN, "www.freebsd.org", "/")
        C.check("the rest of the web passes", True, " 200 " in ok or " 301 " in ok or " 302 " in ok, ok)
        time.sleep(2)
        recs = records(LAN, t0)
        C.check("the gateway's records name lab.portti", {lab_org}, {r.get("org") for r in recs}, f"{len(recs)} records")
        C.check("one blocked, by the org's rule", True, any(r.get("decision") == "block" for r in recs))
        q = f"/logs?type=access&q=freebsd&from_ms={t0 - 60000}"
        st, lv, _ = alice.get(q)
        C.check("alice's log view shows the site's requests", True, any(r.get("device") == LAN for r in lv.get("records", [])) if isinstance(lv, dict) else False)
        st, lv, _ = carol.get(q)
        C.check("carol's does not", False, any(r.get("device") == LAN for r in lv.get("records", [])) if isinstance(lv, dict) else True)

        print("=== 3. nobody else brings these networks")
        st, body, _ = carol.call("POST", carol.org_path("/sites/steal/enroll"), {"sources": ["10.5.1.128/25"]})
        C.check("beta.portti claiming part of them", 422, st, str(body)[:100])
        sh(f"jexec alice ifconfig lo0 alias 10.5.1.200/32")
        t1 = int(time.time() * 1000)
        out = http_from("alice", "10.5.1.200", "www.freebsd.org", "/")
        sh("jexec alice ifconfig lo0 -alias 10.5.1.200")
        C.check("alice's device sourcing the site's network: dropped", "", out)
        time.sleep(1)
        C.check("the gateway saw none of it", 0, len(records("10.5.1.200", t1)))

        print("=== 4. capacity")
        st, ag, _ = api("GET", "/api/agents")
        fibs = min((a.get("report") or {}).get("fibs", 0) for a in ag["agents"])
        used = {o["fib"] for o in api("GET", "/api/orgs")[1]}
        C.check("the gateway reports net.fibs", True, fibs > 1, f"net.fibs={fibs}, used {sorted(used)}")
        n_before = len(api("GET", "/api/orgs")[1])
        refused = None
        for i in range(fibs):  # fill what is left, then one more
            st, body, _ = api("POST", "/api/orgs", {"name": f"capacity test {i}"})
            if st == 201:
                created.append(body["result"]["org"]["id"])
                continue
            refused = (st, body)
            break
        C.check("an org beyond the gateways' FIBs is refused", 409, refused[0] if refused else None, str(refused)[:120])
        C.check("orgs got the free FIBs below net.fibs", True, all(o["fib"] < fibs for o in api("GET", "/api/orgs")[1]))
        C.check("the refused one left nothing", n_before + len(created), len(api("GET", "/api/orgs")[1]))
    finally:
        print("=== 5. clean up")
        for oid in created:
            C.check(f"delete {oid}", 200, api("DELETE", f"/api/orgs/{oid}")[0])
        C.check("site removed", 200, alice.call("DELETE", alice.org_path(f"/sites/{SITE}"))[0])
        sh("jexec site1 service porttisite stop >/dev/null 2>&1; jexec site1 sysrc -q porttisite_enable=NO >/dev/null")
        gone = waitfor(lambda: NET in sh("jexec ptgw wg show pt1 allowed-ips") or NET in sh("jexec ptgw netstat -rn -F 0"), False, 30)
        C.check("the gateway dropped the link and its routes", True, gone is not None)
        alice.close()
        carol.close()
    return C.summary()


if __name__ == "__main__":
    sys.exit(main())
