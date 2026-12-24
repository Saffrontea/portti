#!/bin/sh
# Run on the lab host as root: pf + local_unbound in ptgw, alice routed via ptgw.
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
install -m 644 $S/lab/jails/ptgw/etc/pf.conf $J/ptgw/etc/pf.conf
jexec ptgw pfctl -nf /etc/pf.conf
jexec ptgw sysrc -q pf_enable=YES >/dev/null
jexec ptgw service pf restart

jexec ptgw sysrc -q local_unbound_enable=YES >/dev/null
if [ ! -f $J/ptgw/var/unbound/unbound.conf ]; then
  jexec ptgw local-unbound-setup
fi
install -d $J/ptgw/var/unbound/conf.d
install -m 644 $S/lab/jails/ptgw/etc/unbound-portti.conf $J/ptgw/var/unbound/conf.d/portti.conf
jexec ptgw service local_unbound restart

jexec alice sysrc -q defaultrouter=10.1.0.1 >/dev/null
printf 'nameserver 10.1.0.1\n' > $J/alice/etc/resolv.conf
jexec alice route -q delete default 2>/dev/null || true
jexec alice route -q add default 10.1.0.1
echo "== ptgw pf"; jexec ptgw pfctl -sn; jexec ptgw pfctl -sr | head -3
echo "== alice"; jexec alice netstat -rn -f inet | grep default; jexec alice host -W 3 www.freebsd.org | head -1
