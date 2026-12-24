"""Helpers for live tests of the lab, run on the dev machine: everything
goes through `ssh $LAB_HOST` as root ($LAB_SUDO). No secrets are printed."""

import json
import os
import pathlib
import signal
import subprocess
import sys
import time


def _lab_env() -> tuple[str, str]:
    """LAB_HOST and LAB_SUDO: the environment wins, else lab.local.env at the
    repository root (same rules as dev-env.sh)."""
    vals = {}
    f = pathlib.Path(__file__).resolve().parents[1] / "lab.local.env"
    if f.exists():
        for line in f.read_text().splitlines():
            k, sep, v = line.partition("=")
            if sep and k in ("LAB_HOST", "LAB_SUDO"):
                vals[k] = v
    host = os.environ.get("LAB_HOST") or vals.get("LAB_HOST")
    if not host:
        raise SystemExit("LAB_HOST not set (environment or lab.local.env)")
    return host, os.environ.get("LAB_SUDO") or vals.get("LAB_SUDO") or "sudo"


LAB_HOST, LAB_SUDO = _lab_env()


def _exit_on_signal(signum, _frame):
    """SIGTERM/SIGHUP end a test like Ctrl-C does: as an exception, so every
    try/finally that restores lab state still runs (Python's default for
    SIGTERM is to exit at once, skipping them)."""
    raise SystemExit(128 + signum)


for _sig in (signal.SIGTERM, signal.SIGHUP):
    signal.signal(_sig, _exit_on_signal)

API = "http://10.0.0.3:8080"   # ptctl: the operator's API
WEB = "http://10.0.0.8:8080"   # ptorgweb: the org console (BFF in front of ptorg)
J = "/usr/local/jails/containers"
CA = "/usr/local/share/certs/portti-root.pem"  # in the client jails


class Checks:
    def __init__(self):
        self.failed: list[str] = []
        self.count = 0

    def check(self, what: str, want, got, detail: str = ""):
        self.count += 1
        ok = want == got
        line = ("ok   " if ok else "FAIL ") + what
        if not ok:
            line += f": want {want!r}, got {got!r}"
        elif got not in (True, None):
            line += f" ({got})"
        if detail:
            line += f"\n       {detail}"
        print(line, flush=True)
        if not ok:
            self.failed.append(what)

    def summary(self) -> int:
        print(f"{self.count - len(self.failed)}/{self.count} passed" + ("" if not self.failed else f"; FAILED: {self.failed}"))
        print("ALL OK" if not self.failed else "SOME FAILED")
        return 0 if not self.failed else 1


def sh(script: str, check: bool = False, timeout: int = 180) -> str:
    """Run a shell script on the lab host as root; its stdout."""
    r = subprocess.run(["ssh", LAB_HOST, f"{LAB_SUDO} sh -s"], input=script, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{script!r}: {r.stderr.strip()}")
    return r.stdout


def secret(name: str) -> str:
    """A test credential from ptcp:/root/portti-test-credentials (never printed)."""
    for line in sh(f"cat {J}/ptcp/root/portti-test-credentials").splitlines():
        k, _, v = line.partition("=")
        if k == name:
            return v.strip()
    raise KeyError(name)


def api(method: str, path: str, body=None, token: str = "", etag: str = "") -> tuple[int, object, str]:
    """ptctl's operator side: (status, json body, etag). Default token: the
    lab tests' operator token (read on the lab host); token="-": none."""
    data = json.dumps(body) if body is not None else ""
    auth = '-H "Authorization: Bearer $T"'
    if token == "":
        tok = f"T=$(cat {J}/ptcp/root/portti-test-admin.token)"
    elif token == "-":
        tok, auth = "", ""
    else:
        tok = f"T='{token}'"
    hdr = f'-H "If-Match: \\"{etag}\\""' if etag else ""
    out = sh(f"""{tok}
curl -s -D /tmp/portti-api-h -o /tmp/portti-api-b -w '%{{http_code}}' -X {method} {auth} {hdr} \\
  {"--data-binary @-" if body is not None else ""} '{API}{path}' <<'PORTTIEOF'
{data}
PORTTIEOF
echo; echo "etag:$(awk -F'"' 'tolower($0)~/^etag/{{print $2}}' /tmp/portti-api-h)"; cat /tmp/portti-api-b; rm -f /tmp/portti-api-h /tmp/portti-api-b""")
    status, et, rest = out.split("\n", 2)
    try:
        body_out = json.loads(rest) if rest.strip() else {}
    except ValueError:
        body_out = rest
    return int(status), body_out, et.removeprefix("etag:").strip()


class OrgConsole:
    """An org admin's session at the org console (ptorgweb), as a browser has
    it: a cookie (kept in a jar on the lab host for the session's life), the CSRF
    header on changes. The password goes in the request body, never on a
    command line, and is never printed."""

    _n = 0

    def __init__(self, user: str, password: str, org_id: str = "", base: str = WEB, login: str = "/session/login", logout: str = "/session/logout"):
        OrgConsole._n += 1
        self.jar = f"/tmp/portti-jar-{time.time_ns()}-{OrgConsole._n}"
        self.base, self.logout_path = base, logout
        b = {"user": user, "password": password}
        if org_id:
            b["org_id"] = org_id
        self.status, me, _ = self.call("POST", login, b)
        self.me = me if isinstance(me, dict) else {}
        self.org = self.me.get("org_id", "")

    def call(self, method: str, path: str, body=None, etag: str = "", csrf: bool = True) -> tuple[int, object, str]:
        data = json.dumps(body) if body is not None else ""
        hdr = f'-H "If-Match: \\"{etag}\\""' if etag else ""
        if csrf:
            hdr += " -H 'X-Portti-CSRF: 1'"
        if body is not None:
            hdr += " -H 'Content-Type: application/json'"
        out = sh(f"""curl -s -c {self.jar} -b {self.jar} -D {self.jar}.h -o {self.jar}.b -w '%{{http_code}}' -X {method} {hdr} \\
  {"--data-binary @-" if body is not None else ""} '{self.base}{path}' <<'PORTTIEOF'
{data}
PORTTIEOF
echo; echo "etag:$(awk -F'"' 'tolower($0)~/^etag/{{print $2}}' {self.jar}.h)"; cat {self.jar}.b; rm -f {self.jar}.h {self.jar}.b""")
        status, et, rest = out.split("\n", 2)
        try:
            b = json.loads(rest) if rest.strip() else {}
        except ValueError:
            b = rest
        return int(status), b, et.removeprefix("etag:").strip()

    def org_path(self, rest: str = "") -> str:
        return f"/api/orgs/{self.org}{rest}"

    def get(self, rest: str = ""):
        return self.call("GET", self.org_path(rest))

    def close(self):
        self.call("POST", self.logout_path, {})
        sh(f"rm -f {self.jar}")


def console(dev: str) -> "OrgConsole":
    """The org console of the org whose admin dev is (alice: lab.portti, carol: beta.portti)."""
    dom = {"alice": "lab.portti", "carol": "beta.portti"}[dev]
    c = OrgConsole(f"{dev}@{dom}", secret(dev))
    if c.status != 200:
        raise RuntimeError(f"org console login as {dev}: {c.status} {c.me}")
    return c


def operator_console(user: str, password: str) -> "OrgConsole":
    """An operator's session at ptctl's console (a cookie, as a browser has it)."""
    return OrgConsole(user, password, base=API, login="/api/login", logout="/api/logout")


def top_level() -> tuple[dict, str]:
    """ptctl's top level (the frame without its orgs and version) and its etag."""
    st, f, et = api("GET", "/api/frame")
    assert st == 200, st
    return {k: v for k, v in f.items() if k not in ("orgs", "version")}, et


def portal(jail: str, method: str, path: str, body=None, headers: dict | None = None, raw: str = "") -> tuple[int, str]:
    """An HTTPS request to the portal (login.portti) from a client jail, over
    whatever path that jail has (its tunnel): openssl s_client, so it works
    in jails with only the base system. (status, body)."""
    data = json.dumps(body) if body is not None else ""
    hs = "".join(f"{k}: {v}\r\n" for k, v in (headers or {}).items())
    req = f"{method} {path} HTTP/1.1\r\nHost: login.portti\r\nConnection: close\r\n{hs}"
    if body is not None:
        req += f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n"
    req += "\r\n" + (data if body is not None else raw)
    out = sh(f"""cat <<'PORTTIEOF' | jexec {jail} openssl s_client -quiet -connect login.portti:443 -servername login.portti -CAfile {CA} 2>/dev/null
{req}
PORTTIEOF""")
    # sh() reads text: line ends arrive as "\n"
    head, _, rest = out.partition("\n\n")
    try:
        status = int(head.split()[1])
    except (IndexError, ValueError):
        status = 0
    if "transfer-encoding: chunked" in head.lower():
        rest = dechunk(rest)
    return status, rest


def dechunk(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        j = s.find("\n", i)
        if j < 0:
            break
        n = int(s[i:j].split(";")[0] or "0", 16)
        if n == 0:
            break
        out.append(s[j + 1 : j + 1 + n])
        i = j + 1 + n + 1
    return "".join(out)


def waitfor(fn, want, limit: int):
    """Seconds until fn() == want, or None after limit seconds."""
    t0 = time.time()
    while time.time() - t0 < limit:
        if fn() == want:
            return int(time.time() - t0)
        time.sleep(2)
    return None


# --- Private Access: the lab's two orgs and their "files" app (direct mode) ---

# login domain, device jail, its tunnel address, its resolver, connector jail and
# underlay address, the app host that serves 10.4.0.x in that org
ORGS = [
    ("lab.portti", "alice", "10.2.0.3", "10.2.0.1", "dc1", "10.0.0.4", "app1"),
    ("beta.portti", "carol", "10.2.1.3", "10.2.1.1", "dc2", "10.0.0.5", "app2"),
]
FILES = "10.4.0.20"  # direct app, the same address in both orgs' nets
DB = "10.4.0.10"     # inspected app (db on 5432, wiki on 80)


def org_ids() -> dict[str, str]:
    """login domain -> org id (ptctl's registry)."""
    return {o.get("login_domain"): o["id"] for o in api("GET", "/api/orgs")[1]}


def app_state(dev: str, app: str = "files") -> str:
    for line in sh(f"jexec {dev} ptclient apps 2>/dev/null").splitlines():
        f = line.split()
        if f and f[0] == app:
            return f[1]
    return ""


def connector_path(con: str) -> str:
    for line in sh(f"jexec {con} ptclient device 2>/dev/null").splitlines():
        if line.startswith("direct:") and "path=" in line:
            return line.split("path=")[1].split()[0]
    return ""


def l4_reply(dev: str, addr: str = FILES, port: int = 5432) -> str:
    """First line of the lab's echo service: "portti db on appN ready (you are IP:PORT)"."""
    return sh(f"printf 'ping\\n' | jexec {dev} nc -w 4 {addr} {port} 2>/dev/null | head -1").strip()


def direct_only_hits() -> int:
    """Packets the gateway's explicit direct-only refusals matched."""
    n, take = 0, False
    for line in sh("jexec ptgw pfctl -a portti/pa -sr -v 2>/dev/null").splitlines():
        if "direct-only" in line:
            take = True
            continue
        if take and "Packets:" in line:
            f = line.replace("[", " ").split()
            n += int(f[f.index("Packets:") + 1])
        take = False
    return n


def ptproxy_lines(addr: str = FILES) -> int:
    """ptproxy log lines that name addr as the host."""
    return int(sh(f"grep -c '\"host\":\"{addr}\"' {J}/ptgw/var/log/ptproxy.log").strip() or 0)


def block_udp(dev: str, peer: str):
    """pf in the device jail drops its UDP to and from peer (the connector's underlay)."""
    sh(f"""printf 'pass all\\nblock drop quick inet proto udp from {peer}\\nblock drop quick inet proto udp to {peer}\\n' | jexec {dev} pfctl -q -f - && jexec {dev} pfctl -q -e""", check=True)


def unblock_udp(dev: str):
    sh(f"jexec {dev} pfctl -q -d; jexec {dev} pfctl -q -F rules")


def pair_status(cons: "OrgConsole", dev: str, con: str) -> str:
    """The org admin's view of one device/connector pair: direct, relay or down."""
    for p in cons.get("/direct/status")[1].get("pairs", []):
        if p["user"] == dev and p["connector"] == con:
            return p["status"]
    return ""


class LoginBudget:
    """Failed logins a test causes, kept accounted for (ptauth throttles 5
    failures per 5 minutes per channel and per user):
      - at the start, no key may be blocked: a lockout left by something else
        fails the test at once, naming the key and until when;
      - clear() forgets the failures this test added so far (before a step that
        needs a fresh budget, e.g. a deliberate lockout);
      - at the end (also on failure or a signal), what this test added is
        cleared, so the next test starts from the same state.
    Uses ptctl's operator API (/api/ptauth/throttles), audited there."""

    def __init__(self):
        self.before: dict[str, int] = {}

    @staticmethod
    def throttles() -> list[dict]:
        st, body, _ = api("GET", "/api/ptauth/throttles")
        if st != 200:
            raise RuntimeError(f"/api/ptauth/throttles: {st} {body}")
        return body["throttles"]

    def __enter__(self):
        now = self.throttles()
        blocked = [f"{t['key']} until {t['until']}" for t in now if t["blocked"]]
        if blocked:
            raise SystemExit(f"login throttles already blocked before this test: {blocked}")
        self.before = {t["key"]: t["failures"] for t in now}
        return self

    def added(self) -> list[str]:
        return [t["key"] for t in self.throttles() if t["failures"] > self.before.get(t["key"], 0)]

    def clear(self) -> list[str]:
        keys = self.added()
        if not keys:
            return []
        st, body, _ = api("POST", "/api/ptauth/throttles/clear", {"keys": keys})
        if st != 200:
            raise RuntimeError(f"/api/ptauth/throttles/clear: {st} {body}")
        for k in keys:  # a key that had failures before: those are not ours to keep
            self.before.pop(k, None)
        return body["cleared"]

    def __exit__(self, *exc):
        self.clear()
        return False
