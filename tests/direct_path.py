#!/usr/bin/env python3
"""Direct mode carries the app peer to peer; inspect mode goes through the gateway.

Run on the dev machine: python3 tests/direct_path.py (reads only; changes nothing)

For each org's device (alice in lab.portti, carol in beta.portti):
  - files (direct, 10.4.0.20) answers from its own org's app host and sees the
    device's own tunnel address: no NAT on the way, so no gateway;
  - files.corp over HTTP, by the name its resolver gives;
  - db (inspect, 10.4.0.10:5432) sees the gateway's address: SNAT, the reply
    comes back through it;
  - wiki.corp (inspect, HTTP) still answers through ptproxy.
Then on the gateway: the explicit direct-only refusals matched nothing and
ptproxy logged no request to the direct app. Finally the device's own route to
its connector's underlay address: not through the tunnel.
"""

import sys

from lab import DB, FILES, ORGS, Checks, direct_only_hits, l4_reply, sh, ptproxy_lines


def http_ok(jail: str, url: str) -> bool:
    """fetch(1) from the base system: every client jail has it."""
    return sh(f"jexec {jail} fetch -q -o /dev/null -T 8 {url} && echo ok").strip() == "ok"


def main() -> int:
    c = Checks()
    h0, z0 = direct_only_hits(), ptproxy_lines()
    for (domain, dev, addr, _dns, con, con_addr, app) in ORGS:
        print(f"=== {dev} ({domain})")
        out = l4_reply(dev)
        c.check(f"{dev}: files direct, from {app}, sees {addr}", True, f"on {app}" in out and f"you are {addr}:" in out, out)
        c.check(f"{dev}: http://files.corp/", True, http_ok(dev, "http://files.corp/"))
        out = l4_reply(dev, DB)
        gw = addr.rsplit(".", 1)[0] + ".1"
        c.check(f"{dev}: db inspected, sees the gateway {gw}", True, f"you are {gw}:" in out, out)
        c.check(f"{dev}: http://wiki.corp/ through ptproxy", True, http_ok(dev, "http://wiki.corp/"))
        route = sh(f"jexec {dev} route -n get {con_addr}")
        iface = next((l.split()[-1] for l in route.splitlines() if "interface:" in l), "")
        c.check(f"{dev}: route to {con} ({con_addr}) is the underlay, not the tunnel", True, iface != "" and not iface.startswith("wg"), iface)
    print("=== gateway")
    c.check("direct-only refusals matched nothing", h0, direct_only_hits())
    c.check("ptproxy logged no request to the direct app", z0, ptproxy_lines(FILES))
    return c.summary()


if __name__ == "__main__":
    sys.exit(main())
