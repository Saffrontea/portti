#!/bin/sh
# Run on the lab host as root: build ptproxy in `build`, install into `ptgw`, (re)start it
# when the binary or rc changed. Source: the build jail's tree (sync-src.sh).
#   ssh $LAB_HOST $LAB_SUDO sh /usr/local/jails/containers/build/root/src/lab/deploy-ptproxy.sh
# PTPROXY_FEATURES=mw-via,mw-no-trace (comma-separated cargo features) builds middlewares in.
# PORTTI_TEST=1 runs cargo test first; PORTTI_RESTART=1 restarts even if nothing changed.
set -eu
. "$(dirname "$0")/lablib.sh"
SRC=/root/src/ptproxy
S=$J/build$SRC
F=${PTPROXY_FEATURES:-}
case "$F" in *[!a-z0-9,-]*) echo "bad PTPROXY_FEATURES: $F" >&2; exit 2;; esac
if testing; then
	jexec build sh -c "cd $SRC && cargo test --release -q --features '$F'"
fi
jexec build sh -c "cd $SRC && cargo build --release -q --features '$F'"
jexec ptgw pw usershow ptproxy >/dev/null 2>&1 || jexec ptgw pw useradd ptproxy -c "portti proxy" -d /nonexistent -s /usr/sbin/nologin
jexec ptgw pw usershow ptsign >/dev/null 2>&1 || jexec ptgw pw useradd ptsign -c "portti leaf signer (holds the gateway CA key)" -d /nonexistent -s /usr/sbin/nologin
install -d $J/ptgw/usr/local/bin $J/ptgw/usr/local/etc/rc.d $J/ptgw/usr/local/etc/ptproxy
changed=${PORTTI_RESTART:-}
install_if_changed $S/target/release/ptproxy $J/ptgw/usr/local/bin/ptproxy 755 && changed=1
install_if_changed $S/../lab/jails/ptgw/ptproxy.rc $J/ptgw/usr/local/etc/rc.d/ptproxy 555 && changed=1
[ -f $J/ptgw/usr/local/etc/ptproxy/policy.json ] || install -m 644 $S/../lab/jails/ptgw/policy.json $J/ptgw/usr/local/etc/ptproxy/policy.json
jexec ptgw sysrc -q ptproxy_enable=YES >/dev/null
if [ -n "$changed" ]; then
	restart_wait ptgw ptproxy /var/run/ptproxy.pid /usr/local/bin/ptproxy /var/log/ptproxy.log '"listening"'
else
	echo "ptgw/ptproxy: unchanged, not restarted"
fi
