#!/bin/sh
# Run on the lab host as root: let ptgw forward corp traffic under pf policy.
# - host: devfs ruleset 10 (= vnet + bpf) for ptgw, pflog loaded at boot
# - ptgw: gateway_enable, new pf.conf (NAT + anchor portti/fw); restarts the ptgw jail
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
if ! grep -q '^\[devfsrules_ptgw=10\]' /etc/devfs.rules 2>/dev/null; then
  cat >> /etc/devfs.rules <<'R'
[devfsrules_ptgw=10]
add include $devfsrules_jail_vnet
add path 'bpf*' unhide
R
  service devfs restart
fi
case " $(sysrc -n kld_list 2>/dev/null) " in *" pflog "*) ;; *) sysrc kld_list+=pflog ;; esac
kldload -n pflog
if ! grep -q devfs_ruleset /etc/jail.conf.d/ptgw.conf; then
  sed -i '' '/^  vnet;$/a\
  devfs_ruleset = 10;
' /etc/jail.conf.d/ptgw.conf
fi
grep -n devfs_ruleset /etc/jail.conf.d/ptgw.conf
install -m 644 $S/lab/jails/ptgw/etc/pf.conf $J/ptgw/etc/pf.conf
jexec ptgw pfctl -nf /etc/pf.conf
jexec ptgw sysrc -q gateway_enable=YES ifconfig_pflog0=up >/dev/null
service jail restart ptgw
sleep 4
echo "== ptgw"
jexec ptgw sysctl net.inet.ip.forwarding
jexec ptgw ls /dev/bpf
jexec ptgw ifconfig pflog0 | head -1
for s in pf local_unbound ptproxy ptagent; do jexec ptgw service $s status 2>&1 | head -1; done
echo "== anchor portti/fw"; jexec ptgw pfctl -a portti/fw -sr 2>&1
