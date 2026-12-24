#!/bin/sh
# Run on the lab host as root: Private Access lab. Idempotent.
#   bridge2  10.4.0.0/24  the "data center" (no host IP)
#   dc1      10.0.0.4 (bridge0) + 10.4.0.1 (bridge2): app connector, NAT, pf with no inbound
#   app1     10.4.0.10 (bridge2), default via dc1: appsrv (HTTP :80 "wiki", TCP :5432 "db")
set -eu
J=/usr/local/jails/containers
S=$J/build/root/src
case " $(sysrc -n cloned_interfaces) " in *" bridge2 "*) ;; *) sysrc -q cloned_interfaces+=bridge2 >/dev/null;; esac
sysrc -q ifconfig_bridge2="up" >/dev/null
ifconfig bridge2 >/dev/null 2>&1 || ifconfig bridge2 create
ifconfig bridge2 up
[ -e $J/dc1 ] || mkjail dc1 4 bridge0:10.0.0.4/24:10.0.0.1 bridge2:10.4.0.1/24
[ -e $J/app1 ] || mkjail app1 41 bridge2:10.4.0.10/24:10.4.0.1

# dc1: forwarding + pf; the portal is reached on the gateway's public side
install -m 644 $S/lab/jails/dc/dc1/pf.conf $J/dc1/etc/pf.conf
sysrc -q -f $J/dc1/etc/rc.conf gateway_enable=YES pf_enable=YES pflog_enable=YES >/dev/null
grep -q 'login.portti' $J/dc1/etc/hosts || printf '10.0.0.2\t\tlogin.portti\n' >> $J/dc1/etc/hosts

# app1: the application
jexec build sh -c "cd /root/src/lab/jails/dc/appsrv && go vet ./... && go build -trimpath -o /root/src/lab/jails/dc/appsrv/appsrv ."
install -d $J/app1/usr/local/sbin $J/app1/usr/local/etc/rc.d
install -m 755 $S/lab/jails/dc/appsrv/appsrv $J/app1/usr/local/sbin/appsrv
install -m 555 $S/lab/jails/dc/appsrv/appsrv.rc $J/app1/usr/local/etc/rc.d/appsrv
sysrc -q -f $J/app1/etc/rc.conf appsrv_enable=YES >/dev/null
# a second address for a direct-mode app (an address is either inspected or direct)
sysrc -q -f $J/app1/etc/rc.conf ifconfig_epair410b_alias0="inet 10.4.0.20/32" >/dev/null

for j in dc1 app1; do jls -j $j >/dev/null 2>&1 && service jail restart $j >/dev/null || service jail start $j >/dev/null; done
jls | grep -E 'dc1|app1'
echo "== tests"
t() { if "$@" >/dev/null 2>&1; then echo "OK   $*"; else echo "FAIL $*"; fi; }
t jexec dc1 fetch -qo /dev/null http://10.4.0.10/
t jexec app1 ping -c1 -t3 10.4.0.1
t jexec dc1 ping -c1 -t3 10.0.0.2
echo "-- must FAIL (nothing open at the DC):"
t jexec ptgw nc -z -w 3 10.0.0.4 22
t jexec ptgw ping -c1 -t3 10.0.0.4
