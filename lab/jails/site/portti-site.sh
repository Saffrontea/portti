#!/bin/sh
# A site's router (lab: the jail site1): its WireGuard link to the org's tunnel
# on the gateway, a site of kind wg (docs/org-plane.md, step 7). Any WireGuard
# router does the same; this is the lab's.
#   portti-site enroll CODE   the org admin's site code: send the router's public
#                           key (the private key never leaves here) to the
#                           gateway's portal, keep what it answers, bring the
#                           link up
#   portti-site show          the link
set -eu
D=/usr/local/etc/porttisite
CA=/usr/local/share/certs/portti-root.pem
PORTAL=login.portti
case ${1:-} in
enroll)
	code=${2:?usage: portti-site enroll CODE}
	install -d -m 700 $D
	[ -s $D/wg.key ] || (umask 077; wg genkey > $D/wg.key)
	pub=$(wg pubkey < $D/wg.key)
	body=$(printf '{"code":"%s","public_key":"%s"}' "$code" "$pub")
	out=$(printf 'POST /v1/enroll HTTP/1.1\r\nHost: %s\r\nAccept: text/plain\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' \
		$PORTAL ${#body} "$body" | openssl s_client -quiet -connect $PORTAL:443 -servername $PORTAL -CAfile $CA 2>/dev/null)
	status=$(printf '%s\n' "$out" | head -1 | awk '{print $2}')
	if [ "$status" != 200 ]; then
		echo "portti-site: enroll refused ($status): $(printf '%s\n' "$out" | tail -1)" >&2
		exit 1
	fi
	# KEY=value lines (addresses, ids and base64: no quoting needed)
	printf '%s\n' "$out" | tr -d '\r' | grep -E '^[A-Z_]+=' > $D/site.env.new
	. $D/site.env.new
	[ -n "${SITE:-}" ] || { echo "portti-site: not a site's code" >&2; rm -f $D/site.env.new; exit 1; }
	mv $D/site.env.new $D/site.env
	chmod 600 $D/site.env
	sysrc -q porttisite_enable=YES >/dev/null
	service porttisite restart
	echo "portti-site: site $SITE of org $ORG_ID: $ADDRESS via $ENDPOINT (networks $SOURCES)"
	;;
show)
	. $D/site.env
	echo "site $SITE of org $ORG_ID ($ORG_NAME): $ADDRESS, networks $SOURCES"
	wg show wg0
	;;
*)
	echo "usage: portti-site enroll CODE | show" >&2
	exit 2
	;;
esac
