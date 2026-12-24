#!/bin/sh
# Run on the lab host as root, once (idempotent): a branch site for the lab's site links
# (docs/org-plane.md step 7). The jail site1 (10.0.0.9 on bridge0, outside corp,
# like the connectors) is the site's router; lo1 10.5.1.1/24 stands for the
# networks behind it. It links once an org admin issues a site code
# (org console: Sites) and `jexec site1 portti-site enroll CODE` runs.
set -eu
. "$(dirname "$0")/lablib.sh"
S=$J/build/root/src
[ -d $J/site1 ] || mkjail site1 9
jls -j site1 >/dev/null 2>&1 || service jail start site1
jexec site1 sysrc -q cloned_interfaces+=lo1 ifconfig_lo1="inet 10.5.1.1/24" >/dev/null
jexec site1 sh -c 'ifconfig lo1 >/dev/null 2>&1 || ifconfig lo1 create; ifconfig lo1 inet 10.5.1.1/24'
grep -q 'login.portti' $J/site1/etc/hosts || printf '10.0.0.2\t\tlogin.portti\n' >> $J/site1/etc/hosts
install -d $J/site1/usr/local/share/certs $J/site1/usr/local/sbin $J/site1/usr/local/etc/rc.d
install -m 644 $J/ptcp/var/db/ptctl/ca/root.pem $J/site1/usr/local/share/certs/portti-root.pem
install -m 555 $S/lab/jails/site/portti-site.sh $J/site1/usr/local/sbin/portti-site
install -m 555 $S/lab/jails/site/porttisite.rc $J/site1/usr/local/etc/rc.d/porttisite
echo "site1: ready (lo1 10.5.1.1/24); link it with a site code: jexec site1 portti-site enroll CODE"
