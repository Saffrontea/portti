#!/bin/sh
# Run on the lab host as root: a second org's lab, with the same private net as the
# first one's (orgs in different FIBs may overlap). Idempotent.
#   bridge3  10.4.0.0/24  the second "data center" (no host IP)
#   dc2      10.0.0.5 (bridge0) + 10.4.0.1 (bridge3): app connector, NAT, pf with no inbound
#   app2     10.4.0.10 + 10.4.0.20 (bridge3), default via dc2: appsrv (same apps, says "app2")
#   carol    10.1.0.11 (bridge1, corp): a device of the second org
# Then: create the org (POST /api/orgs), install-client.sh --org-id ID dc2 / carol, enroll.
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
case " $(sysrc -n cloned_interfaces) " in *" bridge3 "*) ;; *) sysrc -q cloned_interfaces+=bridge3 >/dev/null;; esac
sysrc -q ifconfig_bridge3="up" >/dev/null
ifconfig bridge3 >/dev/null 2>&1 || ifconfig bridge3 create
ifconfig bridge3 up
[ -e $J/dc2 ] || mkjail dc2 5 bridge0:10.0.0.5/24:10.0.0.1 bridge3:10.4.0.1/24
[ -e $J/app2 ] || mkjail app2 42 bridge3:10.4.0.10/24:10.4.0.1
[ -e $J/carol ] || mkjail carol 111 bridge1:10.1.0.11/24:10.1.0.1
# dc2 and carol: bpf for portti-netd's same-port probes (both ends send and
# watch them: as dc1)
for j in dc2 carol; do
	grep -q devfs_ruleset /etc/jail.conf.d/$j.conf || sed -i '' 's/^  vnet;$/  vnet;\
  devfs_ruleset = 12;   # bpf for portti-netd heartbeats (same-port probes)/' /etc/jail.conf.d/$j.conf
done

# dc2: forwarding + pf; the portal is reached on the gateway's public side
install -m 644 $S/lab/jails/dc/dc2/pf.conf $J/dc2/etc/pf.conf
sysrc -q -f $J/dc2/etc/rc.conf gateway_enable=YES pf_enable=YES pflog_enable=YES >/dev/null
grep -q 'login.portti' $J/dc2/etc/hosts || printf '10.0.0.2\t\tlogin.portti\n' >> $J/dc2/etc/hosts
# carol: corp resolver (login.portti is answered there)
printf 'nameserver 10.1.0.1\n' > $J/carol/etc/resolv.conf

# app2: the same application (it names its host)
jexec build sh -c "cd /root/src/lab/jails/dc/appsrv && go vet ./... && go build -trimpath -o /root/src/lab/jails/dc/appsrv/appsrv ."
install -d $J/app2/usr/local/sbin $J/app2/usr/local/etc/rc.d
install -m 755 $S/lab/jails/dc/appsrv/appsrv $J/app2/usr/local/sbin/appsrv
install -m 555 $S/lab/jails/dc/appsrv/appsrv.rc $J/app2/usr/local/etc/rc.d/appsrv
sysrc -q -f $J/app2/etc/rc.conf appsrv_enable=YES >/dev/null
sysrc -q -f $J/app2/etc/rc.conf ifconfig_epair420b_alias0="inet 10.4.0.20/32" >/dev/null

for j in dc2 app2 carol; do jls -j $j >/dev/null 2>&1 && service jail restart $j >/dev/null || service jail start $j >/dev/null; done
jls | grep -E 'dc2|app2|carol'
echo "== tests"
t() { if "$@" >/dev/null 2>&1; then echo "OK   $*"; else echo "FAIL $*"; fi; }
t jexec dc2 fetch -qo /dev/null http://10.4.0.10/
t jexec app2 ping -c1 -t3 10.4.0.1
t jexec dc2 ping -c1 -t3 10.0.0.2
t jexec carol ping -c1 -t3 10.1.0.1
echo "-- must FAIL (nothing open at the DC):"
t jexec ptgw nc -z -w 3 10.0.0.5 22
