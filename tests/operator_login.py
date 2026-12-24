#!/usr/bin/env python3
"""Live: an operator (a person) at ptctl's console.

Run on the dev machine: python3 tests/operator_login.py. Seconds.

  - invited with the lab tests' admin API token, the person chooses a password
    (made up here, never printed or written down), logs in: a cookie, no token
  - the session reaches the operator's API, a change needs the CSRF header
  - the operator invites the next person: recorded under that operator
  - logout ends the session; removing the operator ends their logins
  - an org's console session and the operator's are different things
"""
import secrets
import sys

from lab import OrgConsole, WEB, Checks, LoginBudget, api, operator_console, sh, J


def main() -> int:
    C = Checks()
    name = "labop" + secrets.token_hex(3)
    pw = secrets.token_urlsafe(18)
    st, inv, _ = api("POST", "/api/operators/invite", {"name": name})
    C.check("invite (admin API token)", 201, st)
    st, _, _ = api("POST", "/api/operators/accept", {"name": name, "code": inv.get("code", "") + "x", "password": pw}, token="-")
    C.check("a wrong code", 403, st)
    st, me, _ = api("POST", "/api/operators/accept", {"name": name, "code": inv.get("code", ""), "password": pw}, token="-")
    C.check("accept", 201, st)
    op_id = me.get("id", "") if isinstance(me, dict) else ""
    c = operator_console(name, pw)
    C.check("login", (200, False), (c.status, any("token" in k for k in c.me)))
    C.check("the cookie is HttpOnly", True, "#HttpOnly_" in sh(f"cat {c.jar}") and "ptctl_session" in sh(f"cat {c.jar}"))
    C.check("the operator's API with the session", 200, c.call("GET", "/api/orgs")[0])
    C.check("a change without the CSRF header", 403, c.call("POST", "/api/operators/invite", {"name": name + "x"}, csrf=False)[0])
    st, inv2, _ = c.call("POST", "/api/operators/invite", {"name": name + "x"})
    C.check("the operator invites the next one", 201, st)
    st, ops, _ = api("GET", "/api/operators")
    by = [i.get("created_by") for i in ops.get("invites", []) if i["name"] == name + "x"]
    C.check("recorded as the operator's invitation", ["operator:" + op_id], by)
    st, aud, _ = api("GET", "/api/audit?limit=20")
    C.check("the audit log names the person", True, any(r["actor"].get("kind") == "operator" and r["actor"].get("name") == name for r in aud.get("records", [])))
    st = int(sh(f"curl -s -o /dev/null -w '%{{http_code}}' -b {c.jar} {WEB}/session"))
    C.check("an operator's session is nothing at the org console", 401, st)
    c.close()
    C.check("after logout", 401, c.call("GET", "/api/orgs")[0])
    c2 = operator_console(name, pw)
    C.check("delete the operator", 204, api("DELETE", f"/api/operators/{op_id}")[0])
    C.check("their session ends at once", 401, c2.call("GET", "/api/orgs")[0])
    C.check("and they cannot log in", 401, operator_console(name, pw).status)
    C.check("withdraw the second invitation", 204, api("DELETE", f"/api/operators/invites/{name}x")[0])
    sh(f"rm -f {c.jar} {c2.jar}")
    st, ops, _ = api("GET", "/api/operators")
    C.check("no operator or invitation left from this run", False, any(o["name"].startswith(name) for o in ops.get("operators", []) + ops.get("invites", [])))
    logs = sh(f"tail -50 {J}/ptcp/var/log/ptctl.log")
    C.check("the password is nowhere in ptctl's log", False, pw in logs)
    return C.summary()


if __name__ == "__main__":
    with LoginBudget():  # its refused logins are cleared again at the end
        rc = main()
    sys.exit(rc)
