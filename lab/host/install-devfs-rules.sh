#!/bin/sh
# Run on the lab host as root: build /etc/devfs.rules from devfs.rules.in (includes
# expanded by devfs-expand.awk), reload the rulesets and apply them to the
# running jails' /dev (jails started later get them at mount).
#   install-devfs-rules.sh [SRCDIR]   (default: the directory of this script)
set -eu
S=${1:-$(dirname "$0")}
J=/usr/local/jails/containers
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
awk -f "$S/devfs-expand.awk" /etc/defaults/devfs.rules "$S/devfs.rules.in" > "$tmp"
if grep -q '^add include' "$tmp"; then echo "includes left in the output" >&2; exit 1; fi
if cmp -s "$tmp" /etc/devfs.rules; then
	echo "/etc/devfs.rules unchanged"
else
	[ ! -f /etc/devfs.rules ] || cp -p /etc/devfs.rules /etc/devfs.rules.prev
	install -m 644 "$tmp" /etc/devfs.rules
	echo "/etc/devfs.rules installed (previous: /etc/devfs.rules.prev)"
fi
service devfs restart >/dev/null
for j in $(jls name); do
	r=$(jls -j "$j" devfs_ruleset)
	[ "$r" -gt 0 ] && devfs -m "$J/$j/dev" rule -s "$r" applyset
	echo "$j (ruleset $r): $(ls "$J/$j/dev" | tr '\n' ' ')"
done
