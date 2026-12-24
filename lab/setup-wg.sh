#!/bin/sh
# Run on the lab host as root: ptgw pf.conf for the org tunnels (interface group "pt":
# rdr, antispoof, DNS/proxy/ICMP passes, NAT; anchors portti/tun, portti/pa,
# portti/fw) and reload it. The tunnels themselves (pt1, pt2, ...) are created
# by ptagent from the policy's orgs[].wireguard; if_wg must be loaded on the
# host (kld_list+=" if_wg"). Orgs in a FIB other than 0 need net.fibs above it.
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
kldstat -q -m if_wg || { echo "if_wg not loaded on the host" >&2; exit 1; }
jexec ptgw pfctl -nf - < $S/lab/jails/ptgw/etc/pf.conf
install -m 644 $S/lab/jails/ptgw/etc/pf.conf $J/ptgw/etc/pf.conf
jexec ptgw pfctl -f /etc/pf.conf
jexec ptgw pfctl -sr | grep -c . | xargs echo "main rules:"
for a in portti/tun portti/pa portti/fw; do
	jexec ptgw pfctl -a $a -sr | grep -c . | xargs echo "anchor $a rules:"
done
jexec ptgw sysctl -n net.fibs | xargs echo "net.fibs:"
