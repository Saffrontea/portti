#!/usr/bin/env python3
"""DNS: app names are answered per device, on the tunnel only, per org.

Run on the dev machine: python3 tests/dns_views.py (reads only)

  - each device's resolver (its org's tunnel address .1) answers the org's app
    names and the portal;
  - the device's system resolver points at it (resolv.conf) and still resolves
    public names;
  - the gateway's corp address answers no app name (the view is the tunnel's);
  - a connector, asking the same resolver, gets no app names (views are for
    devices);
  - another org's resolver is not reachable from a device.
"""

import sys

from lab import DB, FILES, ORGS, Checks, sh


def ask(jail: str, name: str, server: str = "") -> tuple[str, str]:
    """(rcode, first A) of drill, or ("none", "") when nothing answers."""
    at = f"@{server}" if server else ""
    out = sh(f"timeout 3 jexec {jail} drill {name} {at} 2>/dev/null")
    rcode, a = "none", ""
    for line in out.splitlines():
        f = line.split()
        if "rcode:" in f:
            rcode = f[f.index("rcode:") + 1].rstrip(",")
        if len(f) == 5 and f[0] == name + "." and f[3] == "A" and not a:
            a = f[4]
    return rcode, a


def main() -> int:
    c = Checks()
    for i, (domain, dev, _addr, dns, con, _ca, _app) in enumerate(ORGS):
        print(f"=== {dev} ({domain}), resolver {dns}")
        c.check(f"{dev}: resolv.conf names {dns}", f"nameserver {dns}", sh(f"jexec {dev} grep ^nameserver /etc/resolv.conf").strip())
        c.check(f"{dev}: wiki.corp", ("NOERROR", DB), ask(dev, "wiki.corp", dns))
        c.check(f"{dev}: files.corp", ("NOERROR", FILES), ask(dev, "files.corp", dns))
        c.check(f"{dev}: login.portti answered", "NOERROR", ask(dev, "login.portti", dns)[0])
        c.check(f"{dev}: a public name through the system resolver", "NOERROR", ask(dev, "www.freebsd.org")[0])
        c.check(f"{dev}: the corp address has no app names", "NXDOMAIN", ask(dev, "wiki.corp", "10.1.0.1")[0])
        c.check(f"{con}: a connector gets no app names", "NXDOMAIN", ask(con, "wiki.corp", dns)[0])
        other = ORGS[1 - i][3]
        c.check(f"{dev}: the other org's resolver {other} is out of reach", "none", ask(dev, "wiki.corp", other)[0])
    return c.summary()


if __name__ == "__main__":
    sys.exit(main())
