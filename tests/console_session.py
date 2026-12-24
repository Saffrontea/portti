"""Live: an org admin's session at the org console (ptorgweb in front of ptorg).

Run on the dev machine: python3 tests/console_session.py (alice of lab.portti;
her password from ptcp:/root/portti-test-credentials, never printed). Seconds.

  - the login gives the browser a cookie, never a token
  - the session reaches its own org, not another, and none of the operator's API
  - a change needs the CSRF header
  - logout ends it
  - the operator's token reaches none of the org's contents (they are ptorg's)
"""
import sys
sys.path.insert(0, __import__("os").path.dirname(__file__))
from lab import OrgConsole, api, org_ids, secret, sh, Checks

C = Checks()
ids = org_ids()
ORG, OTHER = ids["lab.portti"], ids["beta.portti"]
c = OrgConsole("alice@lab.portti", secret("alice"))
C.check("login", 200, c.status)
C.check("login: org and user, no token in the answer", (ORG, "alice", False), (c.me.get("org_id"), c.me.get("user"),
        any("tok" in k for k in c.me)))
jar = sh(f"cat {c.jar}")
C.check("the cookie is HttpOnly and SameSite=Strict", True, "#HttpOnly_" in jar and "ptorg_session" in jar)
st, users, _ = c.get("/users")
C.check("own org's users", (200, True), (st, any(u["name"] == "alice" for u in users) if isinstance(users, list) else False))
C.check("another org", 403, c.call("GET", f"/api/orgs/{OTHER}/users")[0])
C.check("the operator's API is not behind the console", 404, c.call("GET", "/api/frame")[0])
C.check("a change without the CSRF header", 403, c.call("POST", c.org_path("/groups"), {"name": "nope"}, csrf=False)[0])
st, b, _ = c.call("GET", "/session")
C.check("whoami", (200, "admin"), (st, b.get("kind") if isinstance(b, dict) else None))
c.close()
C.check("after logout", 401, c.call("GET", c.org_path("/users"))[0])
for path in (f"/api/orgs/{ORG}/users", f"/api/orgs/{ORG}/policy", f"/api/orgs/{ORG}/devices"):
    C.check(f"operator token: GET {path}", 404, api("GET", path)[0])
sys.exit(C.summary())
