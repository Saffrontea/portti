#!/bin/sh
# Middleware e2e inside the build jail only: ptproxy (explicit) and a
# header-echo origin, both on loopback (the origin is a private app, so the
# broker dials it; nothing leaves the jail).
#   jexec build sh /root/src/ptproxy/e2e/middleware.sh BINARY none|all
# none: built without mw-* features (plain HTTP on hyper, no middleware)
# all:  built with --features mw-via,mw-request-id,mw-nosniff,mw-no-trace
set -u
BIN=$1
MODE=$2
E=/tmp/e2e-mw
pkill -f "$E/" 2>/dev/null; sleep 0.5
rm -rf $E; mkdir -p $E/tls $E/trust
cd $E
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1 ($3)"; else echo "FAIL $1: want [$2], got [$3]"; fail=1; fi
}

# --- test CA: root -> gateway intermediate (ptproxy mints from it); root -> origin leaf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 2 -subj /CN=e2e-mw-root 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout inter.key -out inter.csr -subj /CN=e2e-mw-gw 2>/dev/null
printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 2 -extfile ext 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in inter.key -out inter.p8
cat inter.pem root.pem inter.p8 > tls/gateway.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout origin.key -out origin.csr -subj /CN=echo.corp 2>/dev/null
printf 'subjectAltName=DNS:echo.corp\nextendedKeyUsage=serverAuth\n' > oext
openssl x509 -req -in origin.csr -CA root.pem -CAkey root.key -CAcreateserial -out origin.pem -days 2 -extfile oext 2>/dev/null
cp root.pem trust/

# --- origin: answers with what it received, as JSON
cat > echo.py <<'EOF'
import json, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def answer(self):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else b""
        out = json.dumps({"method": self.command, "path": self.path, "body_len": len(body),
                          "headers": {k.lower(): v for k, v in self.headers.items()}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = do_TRACE = answer
    def log_message(self, *a): pass
plain = ThreadingHTTPServer(("127.0.0.1", 80), H)
tls = ThreadingHTTPServer(("127.0.0.1", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1], sys.argv[2])
tls.socket = c.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
tls.serve_forever()
EOF
python3.12 $E/echo.py $E/origin.pem $E/origin.key >origin.log 2>&1 &

cat > policy.json <<'EOF'
{"version":1,"default":"allow","identity":{"ip_bound":true},
 "orgs":[{"id":"o-e2e","name":"E2E","fib":0,"default":"allow",
   "tls_inspection":{"default":"inspect"},
   "users":[{"id":"u-alice","name":"alice"}],
   "devices":[{"ip":"127.0.0.1","user":"alice"}],
   "private_apps":[{"name":"echo","hosts":["echo.corp"],"addrs":["127.0.0.1/32"],"ports":[80,443],"connector":"dc1","mode":"inspect"}]}]}
EOF
$BIN --listen 127.0.0.1:13128 --policy $E/policy.json --user "" --tls-dir $E/tls --trust-dir $E/trust --upstream-h3 off >proxy.log 2>&1 &
sleep 2

P="-x http://127.0.0.1:13128 --cacert $E/root.pem -s"
j() { python3.12 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
# the access record (kind $1) whose path is $2, last one
rec() { grep '"type":"access"' proxy.log | python3.12 -c "
import json,sys
r=[json.loads(l) for l in sys.stdin]; r=[x for x in r if x['kind']=='$1' and (x['path'] or '')=='$2']
print(json.dumps(r[-1]) if r else '{}')"; }

echo "=== $MODE"
# plain HTTP through hyper
out=$(curl $P http://echo.corp/plain?q=1)
check "plain status+path" "/plain?q=1" "$(echo "$out" | j 'd["path"]')"
check "plain host" "echo.corp" "$(echo "$out" | j 'd["headers"].get("host")')"
check "plain no proxy-authorization upstream" "None" "$(echo "$out" | j 'd["headers"].get("proxy-authorization")')"
out=$(curl $P -H 'Proxy-Connection: keep-alive' -H 'Keep-Alive: timeout=5' --data-binary 0123456789 http://echo.corp/post)
check "plain POST body" "POST 10" "$(echo "$out" | j 'd["method"]+" "+str(d["body_len"])')"
check "plain: hop-by-hop not forwarded" "None None" "$(echo "$out" | j 'str(d["headers"].get("proxy-connection"))+" "+str(d["headers"].get("keep-alive"))')"
check "plain response says close" "close" "$(curl $P -D - -o /dev/null http://echo.corp/plain | tr -d '\r' | sed -n 's/^[Cc]onnection: //p')"
check "plain block (private, not an app)" 403 "$(curl $P -o /dev/null -w '%{http_code}' http://127.0.0.2/)"
sleep 0.3
r=$(rec request /plain?q=1)
check "plain record" "explicit h1 origin h1 allow app:echo" "$(echo "$r" | j 'd["mode"]+" "+d["client"]["proto"]+" "+d["proxy"]["response"]+" "+d["origin"]["proto"]+" "+d["decision"]+" "+d["proxy"]["rule"]')"
conn=$(echo "$r" | j 'd["conn"]')
check "plain conn record" "1 None" "$(grep '"type":"access"' proxy.log | grep "\"id\":\"$conn\"" | j 'str(d["requests"])+" "+str(d["decision"])')"

# inspected TLS (h2 to the client)
out=$(curl $P https://echo.corp/tls)
check "inspected path" "/tls" "$(echo "$out" | j 'd["path"]')"

if [ "$MODE" = none ]; then
  check "no middleware: no via" "None" "$(echo "$out" | j 'd["headers"].get("via")')"
  check "chain empty" '[]' "$(grep '"event":"middleware"' proxy.log | j 'json.dumps(d["chain"])')"
else
  check "chain" '["via", "request-id", "nosniff", "no-trace"]' "$(grep '"event":"middleware"' proxy.log | j 'json.dumps(d["chain"])')"
  check "via (inspected h2)" "2 ptproxy" "$(echo "$out" | j 'd["headers"].get("via")')"
  pout=$(curl $P http://echo.corp/plain2)
  check "via (plain h1)" "1.1 ptproxy" "$(echo "$pout" | j 'd["headers"].get("via")')"
  sleep 0.3
  check "x-request-id = record id" "$(rec request /plain2 | j 'd["id"]')" "$(echo "$pout" | j 'd["headers"].get("x-request-id")')"
  check "nosniff (inspected)" "nosniff" "$(curl $P -D - -o /dev/null https://echo.corp/tls | tr -d '\r' | sed -n 's/^x-content-type-options: //Ip')"
  check "nosniff (plain)" "nosniff" "$(curl $P -D - -o /dev/null http://echo.corp/plain | tr -d '\r' | sed -n 's/^x-content-type-options: //Ip')"
  check "TRACE answered locally (inspected)" 405 "$(curl $P -X TRACE -o /dev/null -w '%{http_code}' https://echo.corp/trace)"
  check "TRACE answered locally (plain)" 405 "$(curl $P -X TRACE -o /dev/null -w '%{http_code}' http://echo.corp/trace)"
  sleep 0.3
  check "TRACE record" "local no-trace not_attempted allow 405" "$(rec request /trace | j 'd["proxy"]["response"]+" "+d["proxy"]["middleware"]+" "+d["origin"]["connect"]+" "+d["decision"]+" "+str(d["status"])')"
  check "TRACE answer went through outer on_response (nosniff)" "nosniff" "$(curl $P -X TRACE -D - -o /dev/null https://echo.corp/trace | tr -d '\r' | sed -n 's/^x-content-type-options: //Ip')"
fi

grep -q '"event":"fatal"' proxy.log && { echo "FAIL fatal in log"; fail=1; }
pkill -f "$E/" 2>/dev/null
[ $fail = 0 ] && echo "ALL OK ($MODE)" || { echo "FAILED ($MODE) — logs in $E"; exit 1; }
