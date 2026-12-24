#!/usr/bin/env python3
"""Both orgs end to end, and IDOR: can one org reach another org's things?

Run on the dev machine: python3 tests/orgs_e2e_idor.py
(drives the lab over `ssh $LAB_HOST`; see tests/lab.py).

The lab: org lab.portti (device alice, connector dc1, app host app1) and org
beta.portti (device carol, connector dc2, app host app2). Both orgs have apps
named wiki.corp / files.corp at the same addresses (10.4.0.10 / .20) in
their own routing tables. alice administers lab.portti, carol beta.portti.

  1. e2e per org: tunnel, DNS, inspect L7 / L4, direct, web, org rules, logs
  2. network IDOR: another org's gateway, devices, connectors; gateway FIBs
  3. identity IDOR: portal and IdP logins across orgs, an identity token of
     one org on another org's channel, an org console session on another
     org's and on the operator's endpoints, own-org paths naming another
     org's objects, own policy referencing another org's objects, logs and
     status per org; the operator's token on the orgs' contents
  4. enrollment IDOR: another org's code on a client installed for this
     org is refused, and the client's tunnel survives it (also a restart)

Prints one line per check (what was sent, what was expected, what came back)
and the relevant log lines; the policy is left as it was.
"""

import json
import sys
import time

from lab import J, Checks, LoginBudget, OrgConsole, api, console, portal, secret, sh

C = Checks()


def section(t: str):
    print(f"\n=== {t}", flush=True)


def fetch(jail: str, url: str, timeout: int = 12) -> tuple[bool, str]:
    """GET with the base fetch(1) from a jail: (ok, first body line or error)."""
    out = sh(f"jexec {jail} fetch -T{timeout} -qo - '{url}' 2>&1 | head -3")
    lines = out.strip().splitlines()
    first = lines[0] if lines else ""
    ok = not first.startswith("fetch:") and "Forbidden" not in out and "error" not in first.lower()
    return ok, first


def nc(jail: str, host: str, port: int) -> str:
    return sh(f"printf 'ping\\n' | jexec {jail} nc -w 4 {host} {port} 2>/dev/null | head -1").strip()


def reach(jail: str, addr: str) -> bool:
    return sh(f"jexec {jail} ping -c1 -t3 {addr} >/dev/null 2>&1 && echo yes").strip() == "yes"


def dns(jail: str, name: str, server: str) -> str:
    out = sh(f"jexec {jail} drill -Q {name} @{server} 2>&1 | head -1").strip()
    return out


def orgs_from_consoles():
    """The registry (ptctl, the operator's) and each org's contents (its admin's console)."""
    st, reg, _ = api("GET", "/api/orgs")
    assert st == 200, st
    by_domain = {o["login_domain"]: o for o in reg}
    out = []
    for domain, dev, con, app in (("lab.portti", "alice", "dc1", "app1"), ("beta.portti", "carol", "dc2", "app2")):
        o = by_domain[domain]
        cs = console(dev)
        devices, connectors, users = cs.get("/devices")[1], cs.get("/connectors")[1], cs.get("/users")[1]
        d = next(x for x in devices if x["user"] == dev)
        c = next(x for x in connectors if x["name"] == con)
        gw = o["wireguard"]["net"].rsplit(".", 1)[0] + ".1"
        out.append({"id": o["id"], "domain": domain, "dev": dev, "ip": d["ip"], "con": con, "con_ip": c["ip"], "app": app,
                    "gw": gw, "fib": o["fib"], "net": o["wireguard"]["net"], "users": {u["name"]: u["id"] for u in users}, "console": cs})
    return out


def e2e(o):
    dev, app, ip, gw = o["dev"], o["app"], o["ip"], o["gw"]
    C.check(f"{dev}: ping its gateway {gw}", True, reach(dev, gw))
    C.check(f"{dev}: DNS wiki.corp @{gw}", "wiki.corp.\t60\tIN\tA\t10.4.0.10" in sh(f"jexec {dev} drill wiki.corp @{gw}"), True)
    ok, body = fetch(dev, "http://wiki.corp/")
    C.check(f"{dev}: wiki.corp (inspect L7) is its org's app", True, ok and f"on {app}" in body, body)
    out = nc(dev, "10.4.0.10", 5432)
    C.check(f"{dev}: 10.4.0.10:5432 (inspect L4, SNAT) is its org's app", True, f"on {app}" in out and f"you are {gw}" in out, out)
    out = sh(f"jexec {dev} fetch -T10 -qo - http://files.corp/ 2>&1").strip().splitlines()
    C.check(f"{dev}: files.corp (direct P2P) is its org's app, sees {ip}", True, any(f"on {app}" in l for l in out) and any(f"source: {ip}:" in l for l in out),
            " | ".join(out[:2]))
    ok, body = fetch(dev, "https://www.freebsd.org/", 15)
    C.check(f"{dev}: web (inspected TLS)", True, ok, body[:60])
    ok, body = fetch(dev, "https://www.freebsd.org/security/advisories/", 15)
    want = o["domain"] == "beta.portti"  # only lab.portti has the no-advisories rule
    C.check(f"{dev}: freebsd advisories {'allowed (no such rule in this org)' if want else 'blocked by its org rule'}", want, ok, body[:60])


def last_requests(ip: str, since_ms: int = 0, n: int = 3000):
    out = sh(f"tail -{n} {J}/ptgw/var/log/ptproxy.log | grep '\"client_addr\":\"{ip}\"' | grep '\"kind\":\"request\"'")
    recs = [json.loads(l) for l in out.splitlines() if l.startswith("{")]
    return [r for r in recs if r.get("ts_ms", 0) >= since_ms]


def main() -> int:
    orgs = orgs_from_consoles()
    A, B = orgs
    print("orgs:", ", ".join(f"{o['domain']} {o['id']} fib {o['fib']} ({o['dev']} {o['ip']}, {o['con']} {o['con_ip']}, gw {o['gw']})" for o in orgs))
    saved = {o["id"]: o["console"].get("/policy")[1] for o in orgs}
    t_start = sh("date '+%Y/%m/%d %H:%M:%S'").strip()
    t0_ms = int(time.time() * 1000)

    section("1. e2e, each org")
    for o in orgs:
        e2e(o)
    for o in orgs:
        recs = last_requests(o["ip"], t0_ms)
        C.check(f"{o['dev']}: its access records of this run carry org {o['id']} only (portal included)", {o["id"]}, {r.get("org") for r in recs}, f"{len(recs)} records")

    section("2. network IDOR")
    for me, other in ((A, B), (B, A)):
        d = me["dev"]
        C.check(f"{d} -> {other['domain']}'s gateway {other['gw']} (ping)", False, reach(d, other["gw"]))
        r = dns(d, "wiki.corp", other["gw"])
        C.check(f"{d} -> {other['domain']}'s resolver {other['gw']}", False, "10.4.0.10" in r, r)
        C.check(f"{d} -> {other['dev']} {other['ip']}", False, reach(d, other["ip"]))
        C.check(f"{d} -> {other['con']} {other['con_ip']}", False, reach(d, other["con_ip"]))
        C.check(f"{d} -> {other['con']} {other['con_ip']}:22 (TCP)", "", sh(f"jexec {d} nc -z -w 3 {other['con_ip']} 22 2>&1 && echo open").strip())
    for f, want in ((0, ""), (A["fib"], "app1"), (B["fib"], "app2")):
        got = sh(f"jexec ptgw setfib {f} fetch -T3 -qo - http://10.4.0.10/ 2>/dev/null | head -1")
        C.check(f"gateway FIB {f} -> 10.4.0.10", want, "app1" if "app1" in got else "app2" if "app2" in got else "", got.strip())

    section("3. identity IDOR")
    pw = {A["dev"]: secret(A["dev"]), B["dev"]: secret(B["dev"])}
    uid = {o["dev"]: o["users"][o["dev"]] for o in orgs}
    # first the legitimate logins; the refusals below are 5 failures per device channel:
    # exactly ptauth's limit, so each is a plain 401 (the limit itself is checked further down)
    idtok = {}
    for o in orgs:
        st, body = portal(o["dev"], "POST", "/v1/idp/token", {"grant_type": "password", "user": o["dev"], "password": pw[o["dev"]]})
        C.check(f"IdP: {o['dev']} logs in on its own tunnel", 200, st)
        idtok[o["dev"]] = json.loads(body)["id_token"] if st == 200 else "x"
    for me, other in ((A, B), (B, A)):
        d, od = me["dev"], other["dev"]
        # IdP login from my tunnel as the other org's user, with that user's real password
        for login in (od, f"{od}@{other['domain']}", uid[od]):
            st, body = portal(d, "POST", "/v1/idp/token", {"grant_type": "password", "user": login, "password": pw[od]})
            C.check(f"IdP from {d}'s tunnel as {login!r} (right password): refused", 401, st, body.strip()[:80])
        st, body = portal(d, "POST", "/v1/idp/token", {"grant_type": "password", "user": od, "password": pw[od], "org_id": other["id"]})
        C.check(f"IdP from {d}'s tunnel as {od!r} naming org_id {other['id']}: refused", 401, st, body.strip()[:80])
        form = f"user={uid[od]}&password={pw[od]}"
        st, body = portal(d, "POST", "/login", headers={"Content-Type": "application/x-www-form-urlencoded", "Content-Length": str(len(form))}, raw=form)
        C.check(f"portal /login form from {d}'s tunnel as {od}'s id (right password): refused", 401, st)
        # the other user's identity token, presented on my channel
        st, body = portal(d, "POST", "/v1/session", headers={"Authorization": f"Bearer {idtok[od]}"})
        C.check(f"{od}'s identity token presented on {d}'s channel", 403, st, body.strip()[:90])
        st, body = portal(d, "GET", "/v1/session")
        s = json.loads(body) if st == 200 else {}
        C.check(f"{d}'s session is still its own", (me["id"], d), (s.get("org"), s.get("user")))
    # lockout across orgs: wrong passwords under the other org's user id do not throttle that user.
    # A fresh budget first, so every one of them is counted (on a blocked channel none would be).
    BUDGET.clear()
    sts = [portal(B["dev"], "POST", "/v1/idp/token", {"grant_type": "password", "user": uid[A["dev"]], "password": "wrong-wrong-wrong"})[0] for _ in range(6)]
    C.check(f"6 wrong passwords from {B['dev']}'s tunnel: 5 refused, then the channel is throttled", [401] * 5 + [429], sts)
    st, _ = portal(A["dev"], "POST", "/v1/idp/token", {"grant_type": "password", "user": A["dev"], "password": pw[A["dev"]]})
    C.check(f"after 6 wrong passwords from {B['dev']} under {A['dev']}'s id, {A['dev']} still logs in", 200, st)
    # the org console (ptorgweb, then ptorg): logins across orgs
    for me, other in ((A, B), (B, A)):
        c = OrgConsole(f"{me['dev']}@{other['domain']}", pw[me["dev"]])
        C.check(f"console login {me['dev']}@{other['domain']} (user of the other org)", 401, c.status)
        c = OrgConsole(me["dev"], pw[me["dev"]], org_id=other["id"])
        C.check(f"console login {me['dev']} with org_id {other['id']}", 401, c.status)
    for me, other in ((A, B), (B, A)):
        cs, oid = me["console"], other["id"]
        od, ocon = other["dev"], other["con"]
        reqs = [("GET", f"/api/orgs/{oid}", None), ("PUT", f"/api/orgs/{oid}", {"name": "pwned"}), ("DELETE", f"/api/orgs/{oid}", None),
                ("GET", f"/api/orgs/{oid}/policy", None), ("PUT", f"/api/orgs/{oid}/policy", {"default": "allow"}),
                ("GET", f"/api/orgs/{oid}/policy/test?host=x", None), ("GET", f"/api/orgs/{oid}/policy/history", None),
                ("GET", f"/api/orgs/{oid}/users", None), ("POST", f"/api/orgs/{oid}/users", {"name": "evil"}),
                ("PUT", f"/api/orgs/{oid}/users/{od}", {"groups": []}), ("DELETE", f"/api/orgs/{oid}/users/{od}", None),
                ("PUT", f"/api/orgs/{oid}/users/{od}/password", {"password": "pwned-pwned"}), ("POST", f"/api/orgs/{oid}/users/{od}/token", None),
                ("POST", f"/api/orgs/{oid}/users/{od}/revoke", None), ("POST", f"/api/orgs/{oid}/users/{od}/enroll", None),
                ("GET", f"/api/orgs/{oid}/groups", None), ("POST", f"/api/orgs/{oid}/groups", {"name": "evil"}),
                ("PUT", f"/api/orgs/{oid}/groups/eng", {"members": []}), ("DELETE", f"/api/orgs/{oid}/groups/eng", None),
                ("GET", f"/api/orgs/{oid}/devices", None), ("DELETE", f"/api/orgs/{oid}/devices/{other['ip']}", None),
                ("GET", f"/api/orgs/{oid}/connectors", None), ("POST", f"/api/orgs/{oid}/connectors/{ocon}/enroll", {"routes": ["10.4.0.0/24"]}),
                ("DELETE", f"/api/orgs/{oid}/connectors/{ocon}", None), ("GET", f"/api/orgs/{oid}/direct/status", None),
                ("GET", f"/api/orgs/{oid}/logs", None), ("GET", f"/api/orgs/{oid}/audit", None),
                ("GET", f"/api/orgs/{oid}/support", None), ("POST", f"/api/orgs/{oid}/support", {"operator": "x", "hours": 1})]
        got = {f"{m} {p}": cs.call(m, p, b)[0] for m, p, b in reqs}
        bad = {k: v for k, v in got.items() if v != 403}
        C.check(f"{me['dev']}'s console session on all {len(reqs)} endpoints of {other['domain']}: all 403", {}, bad)
        glob = [("GET", "/api/orgs", None), ("POST", "/api/orgs", {"name": "x"}), ("GET", "/api/frame", None), ("PUT", "/api/frame/top", {"default": "allow"}),
                ("GET", "/api/frame/history", None), ("GET", "/api/logs", None), ("GET", "/api/stats", None), ("GET", "/api/agents", None),
                ("GET", "/api/ca/issued", None), ("GET", "/api/contents", None), ("POST", "/api/agents/report", {}), ("GET", "/api/device-config", None)]
        got = {f"{m} {p}": cs.call(m, p, b)[0] for m, p, b in glob}
        bad = {k: v for k, v in got.items() if v not in (403, 404, 405)}
        C.check(f"{me['dev']}'s console session on {len(glob)} operator and gateway endpoints: none reached", {}, bad)
        mine = me["id"]
        # own-org paths naming the other org's objects
        for m, p, b, want in (("PUT", f"/api/orgs/{mine}/users/{od}", {"groups": []}, 404),
                              ("DELETE", f"/api/orgs/{mine}/users/{od}", None, 404),
                              ("POST", f"/api/orgs/{mine}/users/{od}/enroll", None, 404),
                              ("PUT", f"/api/orgs/{mine}/users/{od}/password", {"password": "pwned-pwned"}, 404),
                              ("DELETE", f"/api/orgs/{mine}/devices/{other['ip']}", None, 404),
                              ("DELETE", f"/api/orgs/{mine}/connectors/{ocon}", None, 404)):
            C.check(f"{me['dev']}: {m} {p} (the other org's object under its own org)", want, cs.call(m, p, b)[0])
        # own policy referencing the other org's objects
        base = saved[mine]
        for what, change in (("an app on the other org's connector", lambda p: p["private_apps"].append(
                                 {"name": "steal", "addrs": ["10.4.0.30/32"], "ports": [80], "connector": ocon, "mode": "inspect"})),
                             ("a rule for the other org's user", lambda p: p["rules"].append(
                                 {"name": "steal", "action": "allow", "hosts": ["x.example"], "users": [od]})),
                             ("the other org's user as admin", lambda p: p["admins"].setdefault("users", []).append(od)),
                             ("sites (the operator's)", lambda p: p.__setitem__("sites", [{"name": "x", "kind": "ip", "sources": [other["net"]]}]))):
            p = json.loads(json.dumps(base))
            change(p)
            st, body, _ = cs.call("PUT", f"/api/orgs/{mine}/policy", p)
            C.check(f"{me['dev']}: own policy with {what}", True, st in (400, 422), f"{st} {str(body)[:100]}")
        # what an org admin sees of its own org
        st, users, _ = cs.get("/users")
        C.check(f"{me['dev']}: own users list has no {od}", False, any(u["name"] == od for u in users) if isinstance(users, list) else True)
        st, ds, _ = cs.get("/direct/status")
        C.check(f"{me['dev']}: own direct status: own pair only", [(me["dev"], me["con"])], [(p["user"], p["connector"]) for p in ds.get("pairs", [])])
        st, logs, _ = cs.get("/logs?type=access&limit=200")
        recs = logs.get("records", []) if isinstance(logs, dict) else []
        own = set(me["users"])
        C.check(f"{me['dev']}: own logs: only its users, nothing of the gateway", (200, True, False), (st, all(r.get("user") in own | {None, ""} for r in recs),
                any(k in r for r in recs for k in ("org", "proxy", "origin", "client", "conn", "id"))), f"{len(recs)} records")
    # the operator: the registry yes, an org's contents no (they are ptorg's, the org's)
    C.check("operator: the registry", 200, api("GET", "/api/orgs")[0])
    for path in (f"/api/orgs/{B['id']}/users", f"/api/orgs/{B['id']}/policy", f"/api/orgs/{B['id']}/devices", f"/api/orgs/{B['id']}/logs"):
        C.check(f"operator: GET {path}", 404, api("GET", path)[0])
    st, f, _ = api("GET", "/api/frame")
    C.check("operator: the frame holds no org's users or devices", False, any(k in o for o in f.get("orgs", []) for k in ("users", "devices", "connectors", "rules")))

    section("4. enrollment IDOR")
    for me, other in ((A, B), (B, A)):
        d = me["dev"]
        key0 = sh(f"cat {J}/{d}/var/db/portti/netd/wg.key | sha256")
        st, body, _ = other["console"].call("POST", other["console"].org_path(f"/users/{other['dev']}/enroll"))
        code = body.get("code", "") if isinstance(body, dict) else ""
        out = sh(f"jexec {d} ptclient enroll {code} 2>&1").strip()
        C.check(f"{d} (installed for {me['domain']}) enrolling with a code of {other['domain']}", True, "another org" in out, out[:110])
        C.check(f"{d}: device key unchanged", key0, sh(f"cat {J}/{d}/var/db/portti/netd/wg.key | sha256"))
        sh(f"jexec {d} service portti_netd restart >/dev/null 2>&1; jexec {d} service portti_agent restart >/dev/null 2>&1; sleep 4")
        C.check(f"{d}: tunnel up again after a netd restart", True, reach(d, me["gw"]))
        ok, body = fetch(d, "http://wiki.corp/")
        C.check(f"{d}: still its own org's app", True, ok and f"on {me['app']}" in body, body)

    # leave the policy as found (the 422s changed nothing; check)
    for o in orgs:
        C.check(f"org {o['domain']} policy unchanged", saved[o["id"]], o["console"].get("/policy")[1])
        o["console"].close()

    section("logs (since the start of this run)")
    print("-- ptorg (console logins, enrollments, org changes):")
    print(sh(f"awk -v t='{t_start}' '$1\" \"$2 >= t' {J}/ptorg/var/log/ptorg.log | grep -E 'console|enroll|org o' | tail -20"))
    print("-- ptauth (console tokens, IdP):")
    print(sh(f"awk -v t='{t_start}' '$1\" \"$2 >= t' {J}/ptcp/var/log/ptauth.log | tail -14"))
    print("-- ptproxy portal decisions on /v1/session and /v1/idp/token:")
    out = sh(f"tail -3000 {J}/ptgw/var/log/ptproxy.log | grep -E '/v1/(session|idp/token)' | grep '\"kind\":\"request\"' | tail -12")
    for l in out.splitlines():
        r = json.loads(l)
        c = r.get("client") or {}
        print(f"  {r.get('client_addr'):10} org={r.get('org')} {c.get('method')} {c.get('path')} -> {r.get('status')}")
    print("-- ptproxy app requests (org per record), last of each device:")
    for o in orgs:
        for r in last_requests(o["ip"])[-3:]:
            print(f"  {r.get('client_addr'):10} org={r.get('org')} user={r.get('user')} {r.get('host')} {r.get('decision')} rule={(r.get('proxy') or {}).get('rule')}")
    return C.summary()


if __name__ == "__main__":
    with LoginBudget() as BUDGET:
        rc = main()
    sys.exit(rc)
