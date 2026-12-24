#!/bin/sh
# Run on the lab host as root (after deploy-ptctl.sh, before deploy-ptproxy.sh):
# names and config the login portal needs on ptgw.
#   ptauth.portti.internal -> ptcp over the control-plane tunnel, for the ptproxy broker route (ptgw's own resolver
#                          does not use local_unbound, so /etc/hosts)
#   login.portti          -> corp DNS (local_unbound), see ptgw/etc/unbound-portti.conf
#   ptorg.portti.internal  -> ptorg (tunnel), for the org route (enrollments, direct configuration)
#   services.json       -> routes + portal; the gateway's tokens come from deploy-ptctl.sh
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
# the control-plane mesh's addresses (setup-ctl-tunnel.sh)
for n in ptauth:10.3.0.2 ptorg:10.3.0.3 ptctl:; do
	sed -i '' "/[[:space:]]${n%%:*}\.portti\.internal\$/d" $J/ptgw/etc/hosts
	if [ -n "${n#*:}" ]; then
		printf '%s\t\t%s.portti.internal\n' ${n#*:} ${n%%:*} >> $J/ptgw/etc/hosts
	fi
done
install -m 644 $S/lab/jails/ptgw/etc/unbound-portti.conf $J/ptgw/var/unbound/conf.d/portti.conf
jexec ptgw service local_unbound restart >/dev/null
install -d $J/ptgw/usr/local/etc/ptproxy
install -m 644 $S/lab/jails/ptgw/services.json $J/ptgw/usr/local/etc/ptproxy/services.json  # read at ptproxy start
for t in ptproxy/ptauth.token ptagent/ptorg.token; do
	test -s $J/ptgw/usr/local/etc/$t || { echo "missing $t: run deploy-ptctl.sh first" >&2; exit 1; }
done
jexec ptgw getent hosts ptauth.portti.internal
jexec ptgw drill -Q login.portti @10.1.0.1 A
