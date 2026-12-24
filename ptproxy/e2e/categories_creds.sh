#!/bin/sh
# URL categories for users who authenticate on the explicit proxy (Proxy-
# Authorization, checked by a real ptauth on loopback), and categories on
# response_rules / dlp_rules. Inside the build jail only: ptauth, ptproxy and a
# loopback origin (private apps: nothing leaves the jail).
#   jexec build sh /root/src/ptproxy/e2e/categories_creds.sh PTPROXY_BIN PTCATDB_BIN PTAUTH_BIN
# alice (group eng) and bob (group sales) of org e2e.example; no device: who
# someone is comes from the credentials only.
set -u
BIN=$1
PTCATDB=$2
PTAUTH=$3
E=/tmp/e2e-catcreds
pkill -f "$E/" 2>/dev/null
rm -rf $E; mkdir -p $E/tls $E/trust $E/feed/blacklists $E/ptauth
cd $E
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1 ($3)"; else echo "FAIL $1: want [$2], got [$3]"; fail=1; fi
}
# wait_for <seconds> <command...>: poll every 0.1 s until the command succeeds
wait_for() { n=$(($1 * 10)); shift; while ! "$@" >/dev/null 2>&1; do n=$((n - 1)); [ $n -gt 0 ] || return 1; sleep 0.1; done; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 2 -subj /CN=e2e-catcreds-root 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout inter.key -out inter.csr -subj /CN=e2e-catcreds-gw 2>/dev/null
printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 2 -extfile ext 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in inter.key -out inter.p8
cat inter.pem root.pem inter.p8 > tls/gateway.pem
cp root.pem trust/

# the feed (UT1 layout); casino.corp is a private app that is also gambling
for l in gambling games bank; do mkdir -p feed/blacklists/$l; done
printf 'casino.example\ncasino.corp\n' > feed/blacklists/gambling/domains
printf 'play.example\n' > feed/blacklists/games/domains
printf 'bank.example\n' > feed/blacklists/bank/domains
tar czf feed.tar.gz -C feed blacklists
"$PTCATDB" build feed.tar.gz out > manifest.json 2>build.log || { cat build.log; exit 1; }
V=$(python3.12 -c "import json; print(json.load(open('manifest.json'))['version'])")
mkdir -p catdb/$V
for id in gambling games finance; do cp out/$V/$id.trie catdb/$V/; done
"$PTCATDB" current out/$V gambling games finance > catdb/current.json

# ptauth: tokens for alice and bob (by user id), org users: set by an org-role token, as ptorg does
# ptauth's own API tokens, issued as on the host (the store is ptauth's data dir)
(umask 077; "$PTAUTH" token create -data $E/ptauth -role org -name e2e > org.token 2>/dev/null
 "$PTAUTH" token create -data $E/ptauth -role gateway -name ptproxy > gateway.token 2>/dev/null)
"$PTAUTH" -listen 127.0.0.1:18443 -data $E/ptauth >ptauth.log 2>&1 &
wait_for 10 curl -sf http://127.0.0.1:18443/v1/keys || { echo "ptauth did not start"; cat ptauth.log; exit 1; }
tok() { curl -sf -X POST -H "Authorization: Bearer $(cat org.token)" http://127.0.0.1:18443/v1/admin/users/$1/token | python3.12 -c "import json,sys; print(json.load(sys.stdin)['token'])"; }
ALICE=$(tok u-alice); BOB=$(tok u-bob)
check "tokens issued" "yes yes" "$([ -n "$ALICE" ] && echo yes) $([ -n "$BOB" ] && echo yes)"

cat > services.json <<EOF
{"routes":{"ptauth":{"host":"127.0.0.1","port":18443}},
 "auth":{"route":"ptauth","token_file":"$E/gateway.token","portal_host":"login.e2e"}}
EOF

cat > origin.py <<'EOF'
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def reply(self, ct, body):
        self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path.startswith("/exe"):
            self.reply("application/x-msdownload", b"MZ" + b"\0" * 62)
        else:
            self.reply("text/plain", b"ok")
    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        b = self.rfile.read(n)
        self.reply("application/json", json.dumps({"len": len(b)}).encode())
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", 80), H).serve_forever()
EOF
python3.12 $E/origin.py >origin.log 2>&1 &

cat > policy.json <<'EOF'
{"version":1,"default":"allow",
 "orgs":[{"id":"o-e2e","name":"E2E","login_domain":"e2e.example","fib":0,"default":"allow",
   "tls_inspection":{"default":"inspect","bypass_categories":["finance"]},
   "groups":[{"id":"g-eng","name":"eng"},{"id":"g-sales","name":"sales"}],
   "users":[{"id":"u-alice","name":"alice","groups":["eng"]},{"id":"u-bob","name":"bob","groups":["sales"]}],
   "private_apps":[
     {"name":"casino","hosts":["casino.corp"],"addrs":["127.0.0.1/32"],"ports":[80],"connector":"dc1","mode":"inspect"},
     {"name":"plain","hosts":["plain.corp"],"addrs":["127.0.0.1/32"],"ports":[80],"connector":"dc1","mode":"inspect"}],
   "rules":[
     {"name":"sales-no-games","action":"block","categories":["games"],"groups":["sales"]},
     {"name":"warn-games","action":"warn","categories":["games"]},
     {"name":"eng-gambling-ok","action":"allow","categories":["gambling"],"groups":["eng"]},
     {"name":"no-gambling","action":"block","categories":["gambling"]},
     {"name":"finance-for-people","action":"allow","categories":["finance"],"require":"user"}],
   "response_rules":[
     {"name":"no-exe-gambling","action":"block","categories":["gambling"],"content_types":["application/x-msdownload"]}],
   "dlp_rules":[
     {"name":"cards-gambling","action":"block","categories":["gambling"],"detectors":["credit_card"]}]}]}
EOF
$BIN --listen 127.0.0.1:13130 --policy $E/policy.json --user "" --tls-dir $E/tls --trust-dir $E/trust --upstream-h3 off --services $E/services.json >proxy.log 2>&1 &
wait_for 10 grep -q '"listening"' proxy.log || { echo "ptproxy did not start"; tail -5 proxy.log; exit 1; }

P="-x http://127.0.0.1:13130 --cacert $E/root.pem -s --max-time 10"
as() { u=$1; shift; case $u in alice) t=$ALICE;; bob) t=$BOB;; *) t=$u;; esac; curl $P --proxy-user "$u@e2e.example:$t" "$@"; }
code() { u=$1; shift; as $u -o /dev/null -w '%{http_code}' "$@"; }
j() { python3.12 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
# the last request record for a path (written when the request ends)
rec() { wait_for 5 grep -q "\"path\":\"$1\"" proxy.log; grep '"type":"access"' proxy.log | python3.12 -c "
import json,sys
r=[json.loads(l) for l in sys.stdin]; r=[x for x in r if x.get('kind')=='request' and (x.get('path') or '')=='$1']
print(json.dumps(r[-1]) if r else '{}')"; }
dec() { rec "$1" | j 'str(d.get("decision"))+" "+str(d.get("proxy",{}).get("rule"))'; }
CARD='4111 1111 1111 1111'

check "categories loaded" 1 "$(grep -c '"event":"categories_loaded"' proxy.log)"

echo "--- request rules by category and group, the user from Proxy-Authorization"
code alice http://play.example/a1 >/dev/null
check "alice: games warn" "warn warn-games" "$(dec /a1)"
code bob http://play.example/b1 >/dev/null
check "bob (sales): games blocked" "block sales-no-games" "$(dec /b1)"
code alice http://casino.example/a2 >/dev/null
check "alice (eng): gambling allowed" "allow eng-gambling-ok" "$(dec /a2)"
check "bob: gambling blocked" 403 "$(code bob http://casino.example/b2)"
check "bob: gambling record" "block no-gambling" "$(dec /b2)"
check "the record: alice by id, a person, of the org" "alice u-alice user o-e2e" "$(rec /a2 | j 'd["client"]["user"]+" "+d["client"]["user_id"]+" "+d["client"]["level"]+" "+d["org"]')"
code alice http://bank.example/a4 >/dev/null
check "alice: finance needs a person, she is one" "allow finance-for-people" "$(dec /a4)"
check "wrong token: refused" 407 "$(curl $P --proxy-user "alice@e2e.example:wrong-token-xxxxxxxx" -o /dev/null -w '%{http_code}' http://play.example/x1)"
check "bob's token as alice: refused" 407 "$(curl $P --proxy-user "alice@e2e.example:$BOB" -o /dev/null -w '%{http_code}' http://play.example/x3)"
# require_auth is omitted: traffic of no org must authenticate (no credentials
# would otherwise escape the org's per-user rules)
st=$(curl $P -o /dev/null -w '%{http_code}' http://play.example/x2)
check "no credentials, no device: sent to authenticate, not decided" "auth" "$(case $st in 302|407) echo auth;; *) echo "status $st";; esac)"
st=$(curl $P -o /dev/null -w '%{http_connect}' https://play.example/x4)
check "no credentials, CONNECT: not let through" "refused" "$(case $st in 200) echo "established";; *) echo refused;; esac)"

echo "--- CONNECT with credentials: the requests inside are the user's"
check "alice: inspected games warn page" 403 "$(code alice https://play.example/a3)"
check "alice: inside record" "warn warn-games" "$(dec /a3)"
check "bob: gambling CONNECT refused" 403 "$(as bob -o /dev/null -w '%{http_connect}' https://casino.example/b3)"

echo "--- response rules by category (private apps on loopback)"
check "gambling host: exe blocked" 403 "$(code alice http://casino.corp/exe1)"
check "record" "block no-exe-gambling" "$(dec /exe1)"
check "gambling host: text passes" 200 "$(code alice http://casino.corp/t1)"
check "uncategorized host: exe passes" 200 "$(code alice http://plain.corp/exe2)"

echo "--- dlp rules by category"
check "gambling host: card blocked" 403 "$(code alice --data-binary "pay $CARD" http://casino.corp/pay1)"
check "record" "block cards-gambling" "$(rec /pay1 | j 'd["decision"]+" "+d["proxy"]["rule"]')"
check "uncategorized host: card passes" 200 "$(code alice --data-binary "pay $CARD" http://plain.corp/pay2)"

echo "--- the gambling trie gone: blocks and scans apply everywhere, the allow no longer does"
"$PTCATDB" current out/$V games finance > catdb/current.json.new && rm catdb/$V/gambling.trie && mv catdb/current.json.new catdb/current.json
wait_for 10 grep -q '"event":"categories_unavailable"' proxy.log
check "categories_unavailable" 1 "$(grep -c '"event":"categories_unavailable"' proxy.log | awk '{print ($1>0)}')"
code alice http://bank.example/f1 >/dev/null
check "alice: the eng allow no longer applies (fail-closed)" "block no-gambling" "$(dec /f1)"
check "uncategorized host: exe now blocked" 403 "$(code alice http://plain.corp/exe3)"
check "uncategorized host: card now blocked" 403 "$(code alice --data-binary "pay $CARD" http://plain.corp/pay3)"
check "uncategorized host: a clean upload still passes" 200 "$(code alice --data-binary "hello" http://plain.corp/clean)"

pkill -f "$E/" 2>/dev/null
[ $fail = 0 ] && echo "ALL OK" || { echo "FAILURES"; tail -5 proxy.log; tail -3 ptauth.log; }
cd /; [ $fail = 0 ] && [ -z "${KEEP:-}" ] && rm -rf $E
exit $fail
