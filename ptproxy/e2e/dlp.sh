#!/bin/sh
# DLP e2e inside the build jail only: ptproxy (explicit) and a recording
# origin on loopback (a private app; nothing leaves the jail). The origin
# writes every request body it received (also a cut one) to bodies/: what
# DLP stopped must not be there.
#   jexec build sh /root/src/ptproxy/e2e/dlp.sh BINARY dlp|nodlp
# dlp:   default build (feature dlp)
# nodlp: built with --no-default-features (must refuse: dlp:unavailable)
set -u
BIN=$1
MODE=$2
E=/tmp/e2e-dlp
pkill -f "$E/" 2>/dev/null; sleep 0.5
rm -rf $E; mkdir -p $E/tls $E/trust $E/bodies
cd $E
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1 ($3)"; else echo "FAIL $1: want [$2], got [$3]"; fail=1; fi
}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 2 -subj /CN=e2e-dlp-root 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout inter.key -out inter.csr -subj /CN=e2e-dlp-gw 2>/dev/null
printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 2 -extfile ext 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in inter.key -out inter.p8
cat inter.pem root.pem inter.p8 > tls/gateway.pem
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout origin.key -out origin.csr -subj /CN=echo.corp 2>/dev/null
printf 'subjectAltName=DNS:echo.corp,DNS:other.corp\nextendedKeyUsage=serverAuth\n' > oext
openssl x509 -req -in origin.csr -CA root.pem -CAkey root.key -CAcreateserial -out origin.pem -days 2 -extfile oext 2>/dev/null
cp root.pem trust/

cat > origin.py <<'EOF'
import hashlib, itertools, json, ssl, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
seq = itertools.count()
OUT = sys.argv[3]
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def body(self):
        got = bytearray()
        try:
            if self.headers.get("transfer-encoding", "").lower() == "chunked":
                while True:
                    size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
                    if size == 0:
                        self.rfile.readline(); break
                    while size:
                        b = self.rfile.read(min(size, 65536))
                        if not b: raise EOFError
                        got += b; size -= len(b)
                    self.rfile.readline()
            else:
                n = int(self.headers.get("content-length") or 0)
                while n:
                    b = self.rfile.read(min(n, 65536))
                    if not b: raise EOFError
                    got += b; n -= len(b)
            return bytes(got), True
        except Exception:
            return bytes(got), False
        finally:
            with open("%s/%06d" % (OUT, next(seq)), "wb") as f: f.write(got)
    def do_POST(self):
        b, whole = self.body()
        if not whole:
            self.close_connection = True; return
        out = json.dumps({"len": len(b), "sha256": hashlib.sha256(b).hexdigest()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers(); self.wfile.write(out)
    do_PUT = do_POST
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
plain = ThreadingHTTPServer(("127.0.0.1", 80), H)
tls = ThreadingHTTPServer(("127.0.0.1", 443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1], sys.argv[2])
tls.socket = c.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
tls.serve_forever()
EOF
python3.12 $E/origin.py $E/origin.pem $E/origin.key $E/bodies >origin.log 2>&1 &

cat > policy.json <<'EOF'
{"version":1,"default":"allow","identity":{"ip_bound":true},
 "orgs":[{"id":"o-e2e","name":"E2E","fib":0,"default":"allow",
   "tls_inspection":{"default":"inspect"},
   "users":[{"id":"u-alice","name":"alice"}],
   "devices":[{"ip":"127.0.0.1","user":"alice"}],
   "private_apps":[
     {"name":"echo","hosts":["echo.corp"],"addrs":["127.0.0.1/32"],"ports":[80,443],"connector":"dc1","mode":"inspect"},
     {"name":"other","hosts":["other.corp"],"addrs":["127.0.0.1/32"],"ports":[80,443],"connector":"dc1","mode":"inspect"}],
   "dlp_rules":[
     {"name":"exempt","action":"allow","hosts":["echo.corp"],"paths":["/exempt*"]},
     {"name":"watch-secrets","action":"monitor","hosts":["echo.corp"],"detectors":["secrets"]},
     {"name":"no-pii","action":"block","hosts":["echo.corp"],"detectors":["credit_card","my_number"],
      "patterns":[{"name":"conf","regex":"社外秘","max_len":16}],"keywords":["Project Falcon"]}]}]}
EOF
$BIN --listen 127.0.0.1:13128 --policy $E/policy.json --user "" --tls-dir $E/tls --trust-dir $E/trust --upstream-h3 off >proxy.log 2>&1 &
sleep 2

P="-x http://127.0.0.1:13128 --cacert $E/root.pem -s"
code() { curl $P -o /dev/null -w '%{http_code}' "$@"; }
j() { python3.12 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
rec() { sleep 0.3; grep '"type":"access"' proxy.log | python3.12 -c "
import json,sys
r=[json.loads(l) for l in sys.stdin]; r=[x for x in r if x['kind']=='request' and (x['path'] or '')=='$1']
print(json.dumps(r[-1]) if r else '{}')"; }
leaked() { grep -rl -e "$1" bodies | wc -l | tr -d ' '; }
CARD='4111 1111 1111 1111'

echo "=== $MODE"
if [ "$MODE" = nodlp ]; then
  check "dlp_unavailable event" 1 "$(grep -c '"event":"dlp_unavailable"' proxy.log)"
  check "body in block scope refused" 403 "$(code --data-binary 'hello' http://echo.corp/a)"
  check "record" "block dlp:unavailable True" "$(rec /a | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+str(d["proxy"]["dlp"]["unavailable"])')"
  check "no body: passes" 200 "$(code http://echo.corp/get)"
  check "out of scope host" 200 "$(code --data-binary "$CARD" http://other.corp/o)"
  check "nothing reached echo.corp's body" 0 "$(leaked hello)"
else
  for s in http https; do
    check "$s clean POST" 200 "$(code --data-binary 'hello world' $s://echo.corp/clean-$s)"
    check "$s card blocked" 403 "$(code --data-binary "pay with $CARD today" $s://echo.corp/card-$s)"
  done
  check "clean body arrives intact" "11" "$(curl $P --data-binary 'hello world' https://echo.corp/len | j 'd["len"]')"
  check "card never reached the origin" 0 "$(leaked '4111 1111')"
  r=$(rec /card-https)
  check "block record: nothing handed on (body < hold)" "0 0" "$(echo "$r" | j 'str(d["proxy"]["dlp"]["released"])+" "+str(d["origin"]["bytes_out"])')"
  up=$(echo "$r" | j 'd["origin"]["conn"]')
  check "its upstream: ended by proxy, cancel" "proxy cancel" "$(grep "\"id\":\"$up\"" proxy.log | j 'd["ended_by"]+" "+d["origin"]["end"]')"
  check "block record" "block no-pii local 403 block credit_card:1" "$(echo "$r" | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+d["proxy"]["response"]+" "+str(d["status"])+" "+d["proxy"]["dlp"]["action"]+" "+",".join(f["detector"]+":"+str(f["count"]) for f in d["proxy"]["dlp"]["findings"])')"
  # a big upload: the card sits 5 MiB in
  python3.12 -c "import sys; sys.stdout.buffer.write(b'a'*(5<<20) + b' 4012 8888 8888 1881 ' + b'b'*(1<<20))" > big
  check "big upload (inspected h2) blocked" 403 "$(code --data-binary @big https://echo.corp/big-h2)"
  check "big upload (plain) blocked" 403 "$(code --data-binary @big http://echo.corp/big-h1)"
  check "big: card never reached the origin" 0 "$(leaked '4012 8888')"
  check "big: origin got a cut body, not the whole" 0 "$(find bodies -size +6143k | wc -l | tr -d ' ')"
  check "big: streamed (the bytes before the card reached the origin, twice)" 2 "$(find bodies -size +4095k | wc -l | tr -d ' ')"
  check "big record: not complete" "False" "$(rec /big-h2 | j 'str(d["proxy"]["dlp"]["complete"])')"
  check "big record: released stops before the card (5 MiB + 1)" True "$(rec /big-h1 | j 'str(4<<20 < d["proxy"]["dlp"]["released"] <= (5<<20)+1)')"
  check "big record: origin.bytes_out = released" True "$(rec /big-h1 | j 'str(d["origin"]["bytes_out"] == d["proxy"]["dlp"]["released"] < d["client"]["bytes_in"])')"
  r=$(rec /big-h1); up=$(echo "$r" | j 'd["origin"]["conn"]')
  check "big plain: upstream ended by proxy" "proxy cancel" "$(grep "\"id\":\"$up\"" proxy.log | j 'd["ended_by"]+" "+d["origin"]["end"]')"
  python3.12 -c "import sys; sys.stdout.buffer.write(b'x'*(3<<20))" > clean
  check "big clean upload passes" "$(sha256 -q clean)" "$(curl $P --data-binary @clean https://echo.corp/big-clean | j 'd["sha256"]')"
  check "clean record: everything released" True "$(rec /big-clean | j 'str(d["proxy"]["dlp"]["released"] == d["proxy"]["dlp"]["scanned"] == d["origin"]["bytes_out"] == 3<<20)')"
  check "monitor: secret passes" 200 "$(code --data-binary 'key AKIAIOSFODNN7EXAMPLE' https://echo.corp/aws)"
  check "monitor record" "allow monitor secrets:aws_access_key:1" "$(rec /aws | j 'd["decision"]+" "+d["proxy"]["dlp"]["action"]+" "+",".join(f["detector"]+":"+str(f["count"]) for f in d["proxy"]["dlp"]["findings"])')"
  check "urlencoded card" 403 "$(code -d 'name=a&card=4111%201111%201111%201111' http://echo.corp/form)"
  check "my number" 403 "$(code --data-binary '{"mn":"1234 5678 9018"}' https://echo.corp/mn)"
  check "keyword, any case" 403 "$(code --data-binary 'about PROJECT falcon' https://echo.corp/kw)"
  check "regex (日本語)" 403 "$(code -H 'Content-Type: application/json' --data-binary '{"t":"これは社外秘です"}' https://echo.corp/conf)"
  printf 'nothing here' | gzip > gz
  check "gzip body refused (undecodable)" 403 "$(code -H 'Content-Encoding: gzip' --data-binary @gz https://echo.corp/gz)"
  check "gzip record" "True" "$(rec /gz | j 'str(d["proxy"]["dlp"]["undecoded"])')"
  check "allow exempts" 200 "$(code --data-binary "$CARD" https://echo.corp/exempt/x)"
  check "out of scope host" 200 "$(code --data-binary "$CARD" https://other.corp/o)"
  check "GET without body" 200 "$(code https://echo.corp/get)"
  check "no matched text in the log" 0 "$(grep -c -e '4111' -e '4012 8888' -e 'AKIAIOSFODNN7EXAMPLE' proxy.log)"
fi

grep -q '"event":"fatal"' proxy.log && { echo "FAIL fatal in log"; fail=1; }
pkill -f "$E/" 2>/dev/null
[ $fail = 0 ] && echo "ALL OK ($MODE)" || { echo "FAILED ($MODE) — logs in $E"; exit 1; }
