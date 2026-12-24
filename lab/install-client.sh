#!/bin/sh
# Run on the lab host as root: build the portti client once and install it into one or
# more client jails (default alice), privilege-separated:
#   portti-netd  (root)   device WireGuard key + tunnel; rc portti_netd re-applies it at boot
#   portti-agent (_portti)  identity / session keep-alive / enrollment; serves front ends
#   ptclient             CLI front end (talks to the agent; -local embeds the core)
# plus the portti root CA.
#
#   install-client.sh [--org-id ID] [JAIL ...]
#     PORTTI_TEST=1     run the client tests before building
#     PORTTI_BUILD=0    install what the last build left (e.g. a second org's jails)
#     PORTTI_RESTART=1  restart the daemons even when nothing they run changed
#
# --org-id fixes the org these clients are for (its id, never its name: names
# need not be unique): enrollment codes of other orgs are refused and logins
# name this org. Without it, a client takes the org of its enrollment code.
# Jails of different orgs: one call per org, the second with PORTTI_BUILD=0.
set -eu
. "$(dirname "$0")/lablib.sh"
ORG=""
if [ "${1:-}" = "--org-id" ]; then
	ORG=$2
	shift 2
	case $ORG in
	*[!a-z0-9_-]* | "") echo "--org-id: an org id (see ptctl GET /api/orgs)" >&2; exit 1 ;;
	esac
fi
[ $# -gt 0 ] || set -- alice
S=$J/build/root/src

if [ "${PORTTI_BUILD:-1}" != 0 ]; then
	if testing; then jexec build sh /root/src/client/build.sh test; else jexec build sh /root/src/client/build.sh; fi
fi
D=$S/client/core/target/daemons/release
for f in $S/client/cli/bin/ptclient $D/portti-netd $D/portti-agent; do
	[ -f $f ] || { echo "install-client: $f not built (run without PORTTI_BUILD=0)" >&2; exit 1; }
done
pem=$(mktemp)
trap 'rm -f $pem' EXIT
curl -sf http://10.0.0.3:8080/api/ca/root.pem > $pem

for JAIL in "$@"; do
	R=$J/$JAIL
	X="jexec $JAIL"
	[ -d $R ] || { echo "install-client: no jail $JAIL" >&2; exit 1; }
	install -d $R/usr/local/bin $R/usr/local/sbin $R/usr/local/etc/rc.d $R/usr/local/share/certs
	netd=${PORTTI_RESTART:-} agent=${PORTTI_RESTART:-}
	install_if_changed $S/client/cli/bin/ptclient $R/usr/local/bin/ptclient 755 || true
	install_if_changed $D/portti-netd $R/usr/local/sbin/portti-netd 755 && netd=1
	install_if_changed $S/client/portti_netd.rc $R/usr/local/etc/rc.d/portti_netd 555 && netd=1
	install_if_changed $D/portti-agent $R/usr/local/sbin/portti-agent 755 && agent=1
	install_if_changed $S/client/portti_agent.rc $R/usr/local/etc/rc.d/portti_agent 555 && agent=1
	install_if_changed $pem $R/usr/local/share/certs/portti-root.pem 644 && agent=1

	# accounts: _portti runs the agent; group portti = who may use the agent (root always may)
	$X pw groupshow portti >/dev/null 2>&1 || $X pw groupadd portti
	$X pw usershow _portti >/dev/null 2>&1 || $X pw useradd _portti -c "portti client agent" -d /nonexistent -s /usr/sbin/nologin -G portti
	$X install -d -m 755 /var/db/portti
	$X install -d -m 700 /var/db/portti/netd
	$X install -d -m 700 -o _portti /var/db/portti/agent

	$X sysrc -q portti_netd_enable=YES portti_agent_enable=YES >/dev/null
	was=$($X sysrc -n portti_agent_args 2>/dev/null || true)
	if [ -n "$ORG" ]; then
		$X sysrc -q portti_agent_args="--org-id $ORG" >/dev/null
	else
		$X sysrc -q -x portti_agent_args 2>/dev/null || true
	fi
	[ "$was" = "${ORG:+--org-id $ORG}" ] || agent=1
	# a jail that never ran them (or was restarted without them): start
	$X service portti_netd status >/dev/null 2>&1 || netd=1
	$X service portti_agent status >/dev/null 2>&1 || agent=1
	# the agent talks to netd: a netd restart is followed by the agent's
	[ -z "$netd" ] || agent=1
	if [ -n "$netd" ]; then
		restart_wait $JAIL portti_netd /var/run/portti_netd.pid /usr/local/sbin/portti-netd /var/log/portti-netd.log 'portti-netd .*: listening on'
	else
		echo "$JAIL/portti_netd: unchanged, not restarted"
	fi
	if [ -n "$agent" ]; then
		restart_wait $JAIL portti_agent /var/run/portti/agent/portti_agent.pid /usr/local/sbin/portti-agent /var/log/portti-agent.log 'portti-agent .*: .*listening on'
	else
		echo "$JAIL/portti_agent: unchanged, not restarted"
	fi
	echo "installed into $JAIL${ORG:+, for org $ORG}"
done
