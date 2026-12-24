#!/usr/bin/env python3
"""Direct mode fails visibly, and never through the gateway's data plane.

Run on the dev machine: python3 tests/direct_fail.py

In org lab.portti (alice, connector dc1), with the relay not allowed for files:
  0. files is direct; `ptclient watch` runs in alice to see the notifications;
  1. alice's UDP to dc1 is dropped (pf in alice): files turns unreachable with
     the reason "no relay allowed", the app does not answer, the gateway
     forwards none of it (direct-only refusals and ptproxy unchanged) and the
     admin sees the pair down;
  2. the drop is lifted: files direct again, the admin sees it direct;
  3. watch told the user both changes;
  4. files moved to group sales (alice is in eng): the device drops the app and
     its peer to dc1, and the gateway refuses the traffic explicitly (its
     direct-only rule matches);
  5. restores the org policy and the pf state (also when a step fails) and
     stops the watch it started.
"""

import sys
import time

from lab import FILES, Checks, app_state, console, block_udp, direct_only_hits, l4_reply, pair_status, sh, unblock_udp, waitfor, ptproxy_lines

DEV, ADDR, CON, CON_ADDR = "alice", "10.2.0.3", "dc1", "10.0.0.4"
WATCH_LOG = "/tmp/portti-test-watch.log"  # in alice
c = Checks()


def answers() -> bool:
    return f"you are {ADDR}:" in l4_reply(DEV)


def apps_line(app: str = "files") -> str:
    return next((l for l in sh(f"jexec {DEV} ptclient apps 2>/dev/null").splitlines() if l.split()[:1] == [app]), "")


def main() -> int:
    con = console("alice")  # the admin of lab.portti
    org = con.org
    st, saved, et = con.get("/policy")
    files = next(a for a in saved["private_apps"] if a["name"] == "files")
    if files.get("relay"):
        print(f"files allows the relay ({files['relay']}) in org {org}: this test needs it off")
        return 1
    watch = ""
    try:
        watch = sh(f"jexec {DEV} sh -c 'ptclient watch > {WATCH_LOG} 2>&1 & echo $!'").strip()
        run(con, saved)
    finally:
        print("=== 5. restore")
        unblock_udp(DEV)
        if watch:
            sh(f"jexec {DEV} kill {watch}")
        c.check("org policy restored", 200, con.call("PUT", con.org_path("/policy"), saved)[0])
        c.check("files direct again", True, waitfor(lambda: app_state(DEV), "direct", 120) is not None)
        con.close()
    return c.summary()


def run(con, saved: dict):
    print("=== 0. files direct")
    c.check("files direct", True, waitfor(lambda: app_state(DEV), "direct", 60) is not None)
    c.check("files answers", True, answers())

    print("=== 1. alice's UDP to dc1 dropped, no relay allowed: unreachable, and said so")
    h0, z0 = direct_only_hits(), ptproxy_lines(FILES)
    block_udp(DEV, CON_ADDR)
    t0 = time.time()
    s = waitfor(lambda: app_state(DEV), "unreachable", 120)
    c.check("files unreachable", True, s is not None, f"after {s}s")
    c.check("the reason: no relay allowed", True, "中継が許可されていません" in apps_line(), apps_line())
    c.check("files does not answer", False, answers())
    c.check("gateway forwarded none of it (direct-only refusals)", h0, direct_only_hits())
    c.check("ptproxy saw none of it", z0, ptproxy_lines(FILES))
    s = waitfor(lambda: pair_status(con, DEV, CON), "down", 90)
    c.check("admin sees the pair down", True, s is not None, f"{int(time.time() - t0)}s after the drop")

    print("=== 2. drop lifted: direct again")
    unblock_udp(DEV)
    s = waitfor(lambda: app_state(DEV), "direct", 90)
    c.check("files direct", True, s is not None, f"after {s}s")
    c.check("files answers", True, answers())
    c.check("admin sees the pair direct", True, waitfor(lambda: pair_status(con, DEV, CON), "direct", 90) is not None)

    print("=== 3. what `ptclient watch` told the user")
    log = sh(f"jexec {DEV} grep 'app files:' {WATCH_LOG}")
    print("       " + log.strip().replace("\n", "\n       "))
    c.check("told: files unreachable", True, "app files: unreachable" in log)
    c.check("told: files direct again", True, log.rfind("app files: direct") > log.find("app files: unreachable") >= 0)

    print("=== 4. files no longer allowed for alice: the gateway refuses it explicitly")
    pol = {**saved, "private_apps": [{**a, "groups": ["sales"]} if a["name"] == "files" else a for a in saved["private_apps"]]}
    c.check("files -> group sales", 200, con.call("PUT", con.org_path("/policy"), pol)[0])
    c.check("alice's device drops files", True, waitfor(lambda: app_state(DEV), "", 60) is not None)
    key = sh(f"jexec {CON} wg show wg0 public-key").strip()
    c.check("alice has no peer to dc1 any more", False, key != "" and key in sh(f"jexec {DEV} wg show wg0 peers"))
    h0 = direct_only_hits()
    c.check("files does not answer", False, answers())
    c.check("the gateway's direct-only rule refused it", True, direct_only_hits() > h0)


if __name__ == "__main__":
    sys.exit(main())
