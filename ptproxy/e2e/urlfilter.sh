#!/bin/sh
# URL categories e2e inside the build jail only: ptproxy (explicit) with a
# small category database built by the ptcatdb CLI from a UT1-shaped feed.
# No origin is needed: the hosts do not resolve here, and what is checked is
# the decision (records, pages, continue), made before any connection.
#   jexec build sh /root/src/ptproxy/e2e/urlfilter.sh PTPROXY_BIN PTCATDB_BIN
set -u
BIN=$1
PTCATDB=$2
E=/tmp/e2e-urlf
pkill -f "$E/" 2>/dev/null; sleep 0.5
rm -rf $E; mkdir -p $E/tls $E/trust $E/feed/blacklists
cd $E
fail=0
check() { # name expected actual
  if [ "$2" = "$3" ]; then echo "ok   $1 ($3)"; else echo "FAIL $1: want [$2], got [$3]"; fail=1; fi
}

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout root.key -out root.pem -days 2 -subj /CN=e2e-urlf-root 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout inter.key -out inter.csr -subj /CN=e2e-urlf-gw 2>/dev/null
printf 'basicConstraints=critical,CA:true,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > ext
openssl x509 -req -in inter.csr -CA root.pem -CAkey root.key -CAcreateserial -out inter.pem -days 2 -extfile ext 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in inter.key -out inter.p8
cat inter.pem root.pem inter.p8 > tls/gateway.pem
cp root.pem trust/

# the feed: UT1 layout (gambling + arjel merge into gambling; bank → finance)
for l in gambling arjel games bank press; do mkdir -p feed/blacklists/$l; done
printf 'casino.example\nlotto.example\n' > feed/blacklists/gambling/domains
printf 'bet.example\n' > feed/blacklists/arjel/domains
printf 'play.example\nplay2.example\n' > feed/blacklists/games/domains
printf 'bank.example\n' > feed/blacklists/bank/domains
printf 'news.example\n' > feed/blacklists/press/domains
tar czf feed.tar.gz -C feed blacklists
"$PTCATDB" build feed.tar.gz out > manifest.json 2>build.log || { cat build.log; exit 1; }
V=$(python3.12 -c "import json; print(json.load(open('manifest.json'))['version'])")
# what ptagent would place: the tries the policy names, and current.json
mkdir -p catdb/$V
for id in gambling games finance; do cp out/$V/$id.trie catdb/$V/; done
"$PTCATDB" current out/$V gambling games finance > catdb/current.json

cat > policy.json <<'EOF'
{"version":1,"default":"allow","identity":{"ip_bound":true},
 "site_aliases":[["casino.example","casino.test"]],
 "orgs":[{"id":"o-e2e","name":"E2E","fib":0,"default":"allow",
   "tls_inspection":{"default":"inspect","bypass_categories":["finance"]},
   "users":[{"id":"u-alice","name":"alice"}],
   "devices":[{"ip":"127.0.0.1","user":"alice"}],
   "recategorize":[{"hosts":["safe.casino.example"],"categories":[]}],
   "rules":[
     {"name":"no-gambling","action":"block","categories":["gambling"],"except":[{"hosts":["lotto.example"],"paths":["/results*"]}]},
     {"name":"warn-games","action":"warn","categories":["games"],"warn_ttl":60},
     {"name":"warn-bank","action":"warn","categories":["finance"]}]}]}
EOF
$BIN --listen 127.0.0.1:13129 --policy $E/policy.json --user "" --tls-dir $E/tls --trust-dir $E/trust --upstream-h3 off >proxy.log 2>&1 &
sleep 3

P="-x http://127.0.0.1:13129 --cacert $E/root.pem -s --max-time 10"
code() { curl $P -o /dev/null -w '%{http_code}' "$@"; }
j() { python3.12 -c "import json,sys; d=json.load(sys.stdin); print($1)"; }
rec() { sleep 0.3; grep '"type":"access"' proxy.log | python3.12 -c "
import json,sys
r=[json.loads(l) for l in sys.stdin]; r=[x for x in r if x['kind']=='request' and (x['path'] or '')=='$1']
print(json.dumps(r[-1]) if r else '{}')"; }
dec() { rec "$1" | j 'str(d.get("decision"))+" "+str(d.get("proxy",{}).get("rule"))'; }
field() { python3.12 -c "import re,sys; print(re.search(r'name=\"$1\" value=\"([^\"]*)\"', open(sys.argv[1]).read()).group(1))" "$2"; }
form() { # page.html → urlencoded continue form (fields as the page has them)
  echo "rule=$(field rule $1)&ttl=$(field ttl $1)&exp=$(field exp $1)&mac=$(field mac $1)&return=$(field return $1 | sed 's|/|%2F|g')"
}

check "categories loaded" 1 "$(grep -c '"event":"categories_loaded"' proxy.log)"
check "no moment without the tries at start" 0 "$(grep -c '"event":"categories_unavailable"' proxy.log)"
check "storage chosen by budget" 1 "$(grep '"event":"categories_loaded"' proxy.log | grep -c '"storage":"heap"\|"storage":"mmap"')"

echo "--- block by category, aliases, recategorize, except"
check "category block" 403 "$(code http://www.casino.example/b1)"
check "record" "block no-gambling ['gambling']" "$(rec /b1 | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+str(d["proxy"]["categories"])')"
check "merged UT1 list (arjel)" "block no-gambling" "$(code http://bet.example/b2 >/dev/null; dec /b2)"
check "site alias" "block no-gambling" "$(code http://casino.test/b3 >/dev/null; dec /b3)"
check "recategorized out" "allow default" "$(code http://safe.casino.example/b4 >/dev/null; dec /b4)"
check "except path" "allow default" "$(code http://lotto.example/results/1 >/dev/null; dec /results/1)"
check "except other path" "block no-gambling" "$(code http://lotto.example/b5 >/dev/null; dec /b5)"
check "uncategorized" "allow default" "$(code http://plain.example/b6 >/dev/null; dec /b6)"
echo "--- except with paths over CONNECT: decided inside (inspected)"
check "inspected except path" "allow default" "$(code https://lotto.example/results/2 >/dev/null; dec /results/2)"
check "inspected other path" 403 "$(code https://lotto.example/b7)"
check "inspected record" "block no-gambling" "$(dec /b7)"

echo "--- warn (plain): page, continue, then through"
curl $P -o page1.html -w '%{http_code}' http://play.example/w1 > st; check "warn page" 403 "$(cat st)"
check "record" "warn warn-games shown" "$(rec /w1 | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+d["proxy"]["warn"]')"
F=$(form page1.html)
check "forged mac" 403 "$(code -d "$(echo "$F" | sed 's/mac=./mac=z/')" http://play.example/.well-known/ptproxy/continue)"
check "other host" 403 "$(code -d "$F" http://play2.example/.well-known/ptproxy/continue)"
curl $P -o /dev/null -D h1 -d "$F" http://play.example/.well-known/ptproxy/continue
check "continue" "303 /w1" "$(awk 'NR==1{c=$2} tolower($1)=="location:"{l=$2} END{print c" "l}' h1 | tr -d '\r')"
check "continue record" "warn accepted" "$(rec /.well-known/ptproxy/continue | j 'd["decision"]+" "+d["proxy"]["warn"]')"
code http://play.example/w2 >/dev/null
check "after continue" "allow continued" "$(rec /w2 | j 'd["decision"]+" "+d["proxy"]["warn"]')"
check "another host still warns" 403 "$(code http://play2.example/w3)"

echo "--- warn inside inspected TLS"
curl $P -o page2.html -w '%{http_code}' https://play2.example/w4 > st; check "inspected warn page" 403 "$(cat st)"
F2=$(form page2.html)
check "inspected continue" 303 "$(code -d "$F2" https://play2.example/.well-known/ptproxy/continue)"
code https://play2.example/w5 >/dev/null
check "inspected after continue" "allow continued" "$(rec /w5 | j 'd["decision"]+" "+d["proxy"]["warn"]')"

echo "--- warn where nothing can be shown (finance: TLS bypass)"
check "bypass warn: CONNECT refused" 403 "$(curl $P -o /dev/null -w '%{http_connect}' https://bank.example/w6)"
check "bypass record" "block warn-bank unshowable" "$(sleep 0.3; grep '"type":"access"' proxy.log | grep '"host":"bank.example"' | grep '"kind":"flow"' | tail -1 | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+d["proxy"]["warn"]')"

echo "--- a new policy naming a new category, written as ptagent does (tries first, then the policy)"
cp out/$V/news.trie catdb/$V/
"$PTCATDB" current out/$V gambling games finance news > catdb/current.json.new && mv catdb/current.json.new catdb/current.json
python3.12 -c "
import json; p=json.load(open('policy.json')); p['version']=2
p['orgs'][0]['rules'].insert(0, {'name':'no-news','action':'block','categories':['news']})
json.dump(p, open('policy.json.new','w'))" && mv policy.json.new policy.json
sleep 4
check "policy v2 loaded" 1 "$(grep '"event":"policy_loaded"' proxy.log | grep -c '"version":2')"
check "never without the news trie" 0 "$(grep -c '"event":"categories_unavailable"' proxy.log)"
check "news blocked" "block no-news" "$(code http://news.example/n1 >/dev/null; dec /n1)"

echo "--- a continue lasts warn_ttl (60 s)"
sleep 61
check "warn again after ttl" 403 "$(code http://play.example/w7)"

echo "--- no database: block rules naming categories match every host (fail-closed)"
rm catdb/current.json
sleep 3
check "categories_unavailable" 1 "$(grep -c '"event":"categories_unavailable"' proxy.log | awk '{print ($1>0)}')"
check "fail-closed" 403 "$(code http://plain.example/f1)"
check "fail-closed record (the first rule naming a category)" "block no-news category database unavailable (fail-closed)" "$(rec /f1 | j 'd["decision"]+" "+d["proxy"]["rule"]+" "+d["proxy"]["message"]')"

pkill -f "$E/" 2>/dev/null
[ $fail = 0 ] && echo "ALL OK" || { echo "FAILURES"; tail -5 proxy.log; }
# KEEP=1 keeps $E (proxy.log, manifest.json, …) after a passing run
cd /; [ $fail = 0 ] && [ -z "${KEEP:-}" ] && rm -rf $E
exit $fail
