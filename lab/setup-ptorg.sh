#!/bin/sh
# Run on the lab host as root, once (idempotent): the org plane's jail (docs/org-plane.md).
#
#   ptorg (10.0.0.8; wg1 10.3.0.3 in the control-plane mesh, setup-ctl-tunnel.sh)
#     ptorg     user ptorg:    the org API; its data /var/db/ptorg (700)
#     ptorgweb  user ptorgweb: the org console's BFF on 10.0.0.8:8080 (no token of any service)
#   ptctl's category database, mounted read only at /var/db/ptctl-catdb (public lists, for lookups)
#
# Then deploy-ptctl.sh installs and starts both (and issues their tokens), setup-logs.sh adds the node.
set -eu
. "$(dirname "$0")/lablib.sh"
[ -d $J/ptorg ] || mkjail ptorg 8
install -d $J/ptorg/var/db/ptctl-catdb
if ! grep -q nullfs /etc/jail.conf.d/ptorg.conf; then
	awk -v m="  mount += \"$J/ptcp/var/db/ptctl/catdb $J/ptorg/var/db/ptctl-catdb nullfs ro 0 0\";" \
		'/^}$/ { print m } { print }' /etc/jail.conf.d/ptorg.conf > /etc/jail.conf.d/ptorg.conf.new
	mv /etc/jail.conf.d/ptorg.conf.new /etc/jail.conf.d/ptorg.conf
fi
# published catdb files readable through the mount (ptctl writes them so from now on)
chmod 755 $J/ptcp/var/db/ptctl/catdb
for f in current previous; do
	[ -f $J/ptcp/var/db/ptctl/catdb/$f ] && chmod 644 $J/ptcp/var/db/ptctl/catdb/$f
done
jls -j ptorg >/dev/null 2>&1 || service jail start ptorg
jexec ptorg sh -c 'for u in ptorg ptorgweb; do pw usershow $u >/dev/null 2>&1 || pw useradd $u -c "portti org plane ($u)" -d /nonexistent -s /usr/sbin/nologin; done'
jexec ptorg install -d -m 700 -o ptorg /var/db/ptorg /usr/local/etc/ptorg
# ptquery's certificate chains to ptctl's root
install -m 644 $J/ptcp/var/db/ptctl/ca/root.pem $J/ptorg/usr/local/etc/ptorg/root.pem
echo "ptorg: jail ready (next: setup-ctl-tunnel.sh, deploy-ptctl.sh, setup-logs.sh)"
