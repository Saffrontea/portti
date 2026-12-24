#!/bin/sh
# Run on the lab host as root: the log platform (docs/log-platform.md). Idempotent.
#
#   every node: logpush (its services' logs + syslogd over loopback UDP)
#   ptlog (10.0.0.6): ptcollect, the store /var/db/ptlog/raw
#   ptq   (10.0.0.7): ptquery, the store mounted read-only (nullfs)
#
# Source is expected at /usr/local/jails/containers/build/root/src/ptlog (sync-src.sh).
# Keys stay where they are made: ptlog and ptq make their TLS keys and send ptcp
# only a CSR; ptcp signs it with ptctl's root (whose key never leaves ptcp).
# Each node's logpush token is issued on ptlog (ptcollect token create); ptlog keeps only its hash.
set -eu
. "$(dirname "$0")/lablib.sh"
S=$J/build/root/src/ptlog
B=$S/target/release
NODES="ptgw ptcp ptorg dc1 dc2 app1 app2 ptlog ptq"

# the logs each node's logpush sends (source id:path), besides syslog and its own
sources() {
	case $1 in
	ptgw) echo "ptproxy:/var/log/ptproxy.log ptagent:/var/log/ptagent.log ptagent-fw:/var/log/ptagent-fw.log ptrelay:/var/log/ptrelay.log" ;;
	ptcp) echo "ptctl:/var/log/ptctl.log ptauth:/var/log/ptauth.log" ;;
	ptorg) echo "ptorg:/var/log/ptorg.log ptorgweb:/var/log/ptorgweb.log" ;;
	dc1 | dc2) echo "portti-agent:/var/log/portti-agent.log portti-netd:/var/log/portti-netd.log" ;;
	app1 | app2) echo "appsrv:/var/log/appsrv.log" ;;
	ptlog) echo "ptcollect:/var/log/ptcollect.log" ;;
	ptq) echo "ptquery:/var/log/ptquery.log" ;;
	esac
}

echo "== build"
if testing; then
	jexec build sh -c "cd /root/src/ptlog && cargo test --release -q 2>&1 | grep -E '^test result|FAILED|panicked'"
fi
jexec build sh -c "cd /root/src/ptlog && cargo build --release -q"

echo "== jails"
[ -d $J/ptlog ] || mkjail ptlog 6
[ -d $J/ptq ] || mkjail ptq 7
for d in $J/ptlog/var/db/ptlog/raw $J/ptq/var/db/ptlog/raw; do
	[ -d $d ] || install -d $d # ptq's is the read-only mount once it is up
done
if ! grep -q nullfs /etc/jail.conf.d/ptq.conf; then
	# ptq sees the store read-only: mounted by jail(8) before ptq starts
	awk -v m="  mount += \"$J/ptlog/var/db/ptlog/raw $J/ptq/var/db/ptlog/raw nullfs ro 0 0\";" \
		'/^}$/ { print m } { print }' /etc/jail.conf.d/ptq.conf > /etc/jail.conf.d/ptq.conf.new
	mv /etc/jail.conf.d/ptq.conf.new /etc/jail.conf.d/ptq.conf
fi
for j in ptlog ptq; do
	jls -j $j >/dev/null 2>&1 || service jail start $j
done

echo "== users"
jexec ptlog sh -c 'pw usershow ptcollect >/dev/null 2>&1 || pw useradd ptcollect -c "portti log collector" -d /nonexistent -s /usr/sbin/nologin'
jexec ptq sh -c 'pw usershow ptquery >/dev/null 2>&1 || pw useradd ptquery -c "portti log query" -d /nonexistent -s /usr/sbin/nologin'
jexec ptlog chown ptcollect /var/db/ptlog/raw

echo "== TLS (ptctl's root signs)"
ROOT=$J/ptcp/var/db/ptctl/ca/root.pem
cert() { # jail service address
	d=/usr/local/etc/$2/tls
	if [ -s $J/$1$d/cert.pem ] && openssl x509 -in $J/$1$d/cert.pem -noout -checkend 2592000 >/dev/null; then
		return # valid for 30 more days
	fi
	jexec $1 sh -c "install -d -m 750 -g $2 $d && umask 077 &&
		openssl ecparam -name prime256v1 -genkey -noout -out $d/key.pem &&
		chown $2 $d/key.pem &&
		openssl req -new -key $d/key.pem -subj /CN=$2 -out /tmp/$2.csr"
	cp $J/$1/tmp/$2.csr $J/ptcp/tmp/$2.csr
	printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:%s\n' $3 > $J/ptcp/tmp/$2.ext
	jexec ptcp sh -c "openssl x509 -req -in /tmp/$2.csr -CA /var/db/ptctl/ca/root.pem -CAkey /var/db/ptctl/ca/root.key \
		-set_serial 0x\$(openssl rand -hex 16) -days 365 -extfile /tmp/$2.ext -out /tmp/$2.pem 2>/dev/null"
	install -m 644 $J/ptcp/tmp/$2.pem $J/$1$d/cert.pem
	rm -f $J/ptcp/tmp/$2.csr $J/ptcp/tmp/$2.ext $J/ptcp/tmp/$2.pem $J/$1/tmp/$2.csr
	openssl verify -CAfile $ROOT $J/$1$d/cert.pem
}
cert ptlog ptcollect 10.0.0.6
cert ptq ptquery 10.0.0.7

echo "== ptcollect, ptquery"
for x in ptlog:ptcollect ptq:ptquery; do
	j=${x%%:*}; svc=${x#*:}
	jexec $j install -d -m 700 -o $svc /var/db/$svc # its API tokens (tokens.json)
	install -d $J/$j/usr/local/bin $J/$j/usr/local/etc/rc.d
	install -m 755 $B/$svc $J/$j/usr/local/bin/$svc
	install -m 555 $S/rc/$svc.rc $J/$j/usr/local/etc/rc.d/$svc
	jexec $j sysrc -q ${svc}_enable=YES >/dev/null
	restart_wait $j $svc /var/run/$svc/$svc.pid /usr/local/bin/$svc /var/log/$svc.log "^$svc: listen "
done

echo "== tokens"
# ptcollect's: one per node (role node, named after it; logpush presents it), ptquery's: ptctl's (role
# client). Issued on ptlog / ptq; the node or ptcp keeps the token, ptlog / ptq only its SHA-384.
for n in $NODES; do
	install -d -m 700 $J/$n/usr/local/etc/logpush
	token_file ptlog ptcollect /var/db/ptcollect node $n $J/$n/usr/local/etc/logpush/token || true
done
if token_file ptq ptquery /var/db/ptquery client ptctl $J/ptcp/usr/local/etc/ptctl/ptquery.token; then
	restart_wait ptcp ptctl /var/run/ptctl.pid /usr/local/bin/ptctl /var/log/ptctl.log 'operator API \+ UI on'
fi
# ptorg's: the org plane's own (it shows each org its records only)
if token_file ptq ptquery /var/db/ptquery client ptorg $J/ptorg/usr/local/etc/ptorg/ptquery.token ptorg:ptorg; then
	restart_wait ptorg ptorg /var/run/ptorg/ptorg.pid /usr/local/bin/ptorg /var/log/ptorg.log 'ptorg gateway API on'
fi

echo "== logpush and syslogd on every node"
for n in $NODES; do
	install -d $J/$n/usr/local/bin $J/$n/usr/local/etc/rc.d $J/$n/etc/syslog.d
	install -m 755 $B/logpush $J/$n/usr/local/bin/logpush
	install -m 555 $S/rc/logpush.rc $J/$n/usr/local/etc/rc.d/logpush
	install -m 644 $ROOT $J/$n/usr/local/etc/logpush/ca.pem
	files=""
	for s in $(sources $n) logpush:/var/log/logpush.log; do
		files="$files${files:+,}
    {\"source\": \"${s%%:*}\", \"path\": \"${s#*:}\"}"
	done
	cat > $J/$n/usr/local/etc/logpush/config.json <<EOF
{
  "collector": "https://10.0.0.6:6514",
  "token_file": "/usr/local/etc/logpush/token",
  "ca_file": "/usr/local/etc/logpush/ca.pem",
  "state_dir": "/var/db/logpush",
  "first_start": "end",
  "files": [$files
  ],
  "syslog": {"listen": "127.0.0.1:5514"}
}
EOF
	# syslogd forwards everything to logpush; -s (not -ss): no remote input,
	# but a socket to send from
	printf '*.*\t@127.0.0.1:5514\n' > $J/$n/etc/syslog.d/logpush.conf
	jexec $n sysrc -q syslogd_flags="-s -O rfc5424" logpush_enable=YES >/dev/null
	restart_wait $n logpush /var/run/logpush.pid /usr/local/bin/logpush /var/log/logpush.log '^logpush: [0-9]+ file sources'
	# syslogd only once logpush listens: a datagram sent before is lost (and
	# syslogd reports the ICMP error on its next send)
	i=0
	until jexec $n sockstat -4 -l -P udp -p 5514 | grep -q logpush || [ $i -ge 50 ]; do
		sleep 0.1
		i=$((i + 1))
	done
	jexec $n service syslogd restart >/dev/null
done

