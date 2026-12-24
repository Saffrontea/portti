#!/bin/sh
# portti foundation: corp net bridge1 (no host IP, no NAT) + ptgw/ptcp/build/alice jails. Idempotent.
set -eu
install -m 755 "$(dirname "$0")/mkjail" /usr/local/sbin/mkjail
case " $(sysrc -n cloned_interfaces) " in *" bridge1 "*) ;; *) sysrc cloned_interfaces+=bridge1;; esac
sysrc ifconfig_bridge1="up"
ifconfig bridge1 >/dev/null 2>&1 || ifconfig bridge1 create
ifconfig bridge1 up
mk() { [ -e /usr/local/jails/containers/$1 ] || mkjail "$@"; }
mk ptgw   2   bridge0:10.0.0.2/24:10.0.0.1 bridge1:10.1.0.1/24
mk ptcp   3
mk build 20
mk alice 110 bridge1:10.1.0.10/24
for j in ptgw ptcp build alice; do service jail start $j; done
jls
echo "== tests"
t() { if "$@" >/dev/null 2>&1; then echo "OK   $*"; else echo "FAIL $*"; fi; }
t jexec alice ping -c1 -t3 10.1.0.1
t jexec ptgw   ping -c1 -t3 10.0.0.1
t jexec ptgw   fetch -qo /dev/null https://www.freebsd.org/
t jexec build fetch -qo /dev/null https://www.freebsd.org/
echo "-- must FAIL (no path out of corp):"
t jexec alice ping -c1 -t3 10.0.0.1
t jexec alice ping -c1 -t3 8.8.8.8
t jexec alice fetch -T5 -qo /dev/null "http://$(route -n get default | awk '/gateway:/ {print $2}')/"   # the host's LAN gateway
