#!/bin/sh
# One-shot jail host setup for the lab host (FreeBSD 15.1 arm64, UFS). Idempotent.
set -eu
REL=15.1-RELEASE
J=/usr/local/jails; T=$J/templates/$REL
echo "== dirs"; mkdir -p $J/media $J/templates $J/containers /etc/jail.conf.d

echo "== base"
if [ ! -x $T/bin/sh ]; then
  [ -s $J/media/$REL-base.txz ] || fetch -o $J/media/$REL-base.txz https://download.freebsd.org/releases/arm64/aarch64/$REL/base.txz
  mkdir -p $T && tar -xf $J/media/$REL-base.txz -C $T --unlink
fi
echo "== patch template"
PAGER=cat freebsd-update -b $T --currently-running $REL --not-running-from-cron fetch install || true
echo "template: $(chroot $T freebsd-version -u)"

echo "== network"
sysrc cloned_interfaces+=bridge0 ifconfig_bridge0="inet 10.0.0.1/24 up" \
      gateway_enable=YES pf_enable=YES jail_enable=YES jail_parallel_start=YES
ifconfig bridge0 >/dev/null 2>&1 || ifconfig bridge0 create
ifconfig bridge0 inet 10.0.0.1/24 up
sysctl net.inet.ip.forwarding=1
[ -f /etc/pf.conf ] && [ ! -f /etc/pf.conf.orig ] && cp /etc/pf.conf /etc/pf.conf.orig
cat > /etc/pf.conf <<'PF'
ext_if = "vtnet0"
jail_net = "10.0.0.0/24"
set skip on lo0
nat on $ext_if inet from $jail_net to any -> ($ext_if)
pass all
PF
kldload -n pf
pfctl -nf /etc/pf.conf && service pf restart

echo "== jail.conf"
cat > /etc/jail.conf <<'JC'
exec.start   = "/bin/sh /etc/rc";
exec.stop    = "/bin/sh /etc/rc.shutdown jail";
exec.clean;
mount.devfs;
devfs_ruleset = 5;
allow.raw_sockets;
path = "/usr/local/jails/containers/$name";
host.hostname = "$name";
.include "/etc/jail.conf.d/*.conf";
JC
install -m 755 "$(dirname "$0")/mkjail" /usr/local/sbin/mkjail

echo "== sample jail"
[ -e $J/containers/play ] || mkjail play 10
service jail start play || true
jls
echo "== test"
jexec play ping -c 2 -t 5 10.0.0.1 && jexec play host -W 5 www.freebsd.org && \
  jexec play fetch -qo /dev/null https://www.freebsd.org/ && echo "NETWORK OK"
