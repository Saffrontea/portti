#!/bin/sh
# Run on the lab host as root: build ptctl/ptauth/ptorg/ptorgweb/ptagent/ptrelay in `build`, install ptctl+ptauth
# into ptcp, ptorg+ptorgweb into ptorg and ptagent+ptrelay into ptgw; restart only what changed. Source:
# the build jail's tree (sync-src.sh).
#   ssh $LAB_HOST $LAB_SUDO sh /usr/local/jails/containers/build/root/src/lab/deploy-ptctl.sh
# ptctl and ptorg link the URL category library (catdb, Rust) over cgo: built first.
# PORTTI_TEST=1 runs cargo test, go vet and go test first; PORTTI_RESTART=1 restarts all.
set -eu
. "$(dirname "$0")/lablib.sh"
S=$J/build/root/src
if testing; then
	jexec build sh -c "cd /root/src/catdb && cargo test --release -q"
fi
jexec build sh -c "cd /root/src/catdb && cargo build --release -q"
if testing; then
	# -count=1: go does not see changes inside libptcatdb.a, so cached test results could be stale
	jexec build sh -c "cd /root/src/ptctl && go vet ./... && go test -count=1 ./..."
fi
jexec build sh -c "cd /root/src/ptctl && go build -trimpath -o bin/ ./cmd/..."

# svc JAIL NAME RC_SRC PATTERN [FORCE] [PIDFILE]: install binary + rc, enable, restart (and wait)
# if either changed (or FORCE is set: a token it reads was reissued).
svc() {
	install -d $J/$1/usr/local/bin $J/$1/usr/local/etc/rc.d
	c=${PORTTI_RESTART:-}${5:-}
	install_if_changed $S/ptctl/bin/$2 $J/$1/usr/local/bin/$2 755 && c=1
	install_if_changed $S/lab/jails/$3 $J/$1/usr/local/etc/rc.d/$2 555 && c=1
	jexec $1 sysrc -q ${2}_enable=YES >/dev/null
	if [ -n "$c" ]; then
		restart_wait $1 $2 ${6:-/var/run/$2.pid} /usr/local/bin/$2 /var/log/$2.log "$4"
	else
		echo "$1/$2: unchanged, not restarted"
	fi
}
# Order matters: ptauth first (ptctl and ptorg talk to it, with ptauth tokens), then ptctl (its tokens
# for the gateway, ptorg and the lab tests), ptorg (its token for the gateway), ptorgweb, the gateway.
install -d $J/ptgw/usr/local/etc/ptproxy   # mode untouched: the ptproxy worker reads policy.json here
svc ptcp ptauth ptcp/ptauth.rc 'ptauth listening on'
r_ptctl= r_ptorg= r_ptagent= r_ptproxy=
token_file ptcp ptauth /var/db/ptauth admin ptctl $J/ptcp/usr/local/etc/ptctl/ptauth.token && r_ptctl=1
token_file ptcp ptauth /var/db/ptauth gateway ptgw $J/ptgw/usr/local/etc/ptproxy/ptauth.token && r_ptproxy=1
token_file ptcp ptauth /var/db/ptauth org ptorg $J/ptorg/usr/local/etc/ptorg/ptauth.token ptorg:ptorg && r_ptorg=1
svc ptcp ptctl ptcp/ptctl.rc 'operator API \+ UI on' $r_ptctl
token_file ptcp ptctl /var/db/ptctl agent ptgw $J/ptgw/usr/local/etc/ptagent/token && r_ptagent=1
token_file ptcp ptctl /var/db/ptctl orgplane ptorg $J/ptorg/usr/local/etc/ptorg/ptctl.token ptorg:ptorg && r_ptorg=1
token_file ptcp ptctl /var/db/ptctl admin "lab tests" $J/ptcp/root/portti-test-admin.token || true
svc ptorg ptorg ptorg/ptorg.rc 'ptorg gateway API on' "$r_ptorg" /var/run/ptorg/ptorg.pid
# ptgw's ptorg token: ptagent's, and ptproxy's for the relays (services.json org_token_file)
token_file ptorg ptorg /var/db/ptorg agent ptgw $J/ptgw/usr/local/etc/ptagent/ptorg.token && r_ptagent=1 r_ptproxy=1
svc ptorg ptorgweb ptorg/ptorgweb.rc 'ptorgweb on' '' /var/run/ptorgweb/ptorgweb.pid
# ptagent gives the gateway CA bundle to this account's group (ptproxy's signer)
jexec ptgw pw usershow ptsign >/dev/null 2>&1 || jexec ptgw pw useradd ptsign -c "portti leaf signer (holds the gateway CA key)" -d /nonexistent -s /usr/sbin/nologin
svc ptgw ptagent ptgw/ptagent.rc 'ptagent .*: ctl=' $r_ptagent
svc ptgw ptrelay ptgw/ptrelay.rc ''
if [ -n "$r_ptproxy" ]; then
	restart_wait ptgw ptproxy /var/run/ptproxy.pid /usr/local/bin/ptproxy /var/log/ptproxy.log '"listening"'
fi
