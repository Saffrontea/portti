# Shared helpers for the lab-host-side install scripts (sourced: `. "$(dirname "$0")/lablib.sh"`).
# The scripts run from the build jail's source tree on the host, as root:
#   ssh $LAB_HOST $LAB_SUDO sh /usr/local/jails/containers/build/root/src/lab/deploy-ptproxy.sh
#
# PORTTI_TEST=1     run the test suites before building (default: build only)
# PORTTI_RESTART=1  restart services even when nothing they run changed
J=/usr/local/jails/containers

testing() { [ "${PORTTI_TEST:-}" = 1 ]; }

# install_if_changed SRC DST MODE: install only when the content differs.
# True when DST was (re)installed. Release builds are reproducible (strip,
# -trimpath), so an unchanged source gives a byte-identical binary.
install_if_changed() {
	if [ -f "$2" ] && cmp -s "$1" "$2"; then
		return 1
	fi
	install -m "$3" "$1" "$2"
}

# restart_wait JAIL SVC PIDFILE BIN LOG [PATTERN] [TIMEOUT_S]
# (PIDFILE, BIN, LOG: paths inside the jail.) Restart the service and poll
# every 0.1 s until its pid is alive, the process started after BIN was
# written (so the new binary runs, not a leftover), and PATTERN (grep -E) has
# appeared in LOG since the restart. Fails with the log tail after TIMEOUT_S, or
# as soon as neither the process nor its daemon(8) supervisor is left.
restart_wait() {
	_j=$1 _svc=$2 _pf=$J/$1$3 _bin=$J/$1$4 _log=$J/$1$5 _pat=${6:-} _lim=${7:-10}
	_off=$(stat -f %z "$_log" 2>/dev/null || echo 0)
	jexec "$_j" service "$_svc" restart >/dev/null
	_m=$(stat -f %m "$_bin")
	_i=0
	while :; do
		_pid=$(cat "$_pf" 2>/dev/null || true)
		if [ -n "$_pid" ] && _et=$(ps -o etimes= -p "$_pid" 2>/dev/null); then
			if [ $(($(date +%s) - _et)) -ge $((_m - 1)) ]; then
				[ "$(stat -f %z "$_log" 2>/dev/null || echo 0)" -ge "$_off" ] || _off=0 # rotated
				if [ -z "$_pat" ] || tail -c +$((_off + 1)) "$_log" | grep -qE -- "$_pat"; then
					echo "$_j/$_svc: up, pid $_pid ($((_i / 10)).$((_i % 10)) s)"
					return 0
				fi
			fi
		elif [ $_i -ge 3 ] && ! pgrep -q -j "$_j" -f "^daemon: $_svc\["; then
			break # no process and no daemon(8) supervisor: it exited, do not wait out the timeout
		fi
		_i=$((_i + 1))
		[ $_i -lt $((_lim * 10)) ] || break
		sleep 0.1
	done
	echo "$_j/$_svc: not up after $((_i / 10)).$((_i % 10)) s; $5:" >&2
	tail -n 5 "$_log" >&2
	return 1
}

# token_file JAIL SVC DATA ROLE NAME FILE [OWNER_JAIL:USER]: make FILE (a host path) hold a working
# API token of SVC (ptctl/ptauth/ptorg internal/apitoken, ptlog portti-apitoken: the same store) with ROLE
# and NAME: kept while it works, else issued anew in JAIL (`SVC token create -data DATA`). True when
# issued. OWNER: the file (0600) belongs to USER of OWNER_JAIL (a service that runs as that user).
# (A token whose file was lost still works until revoked: in ptctl's UI, or `SVC token delete`.)
token_file() {
	if [ -s "$6" ] && jexec $1 /usr/local/bin/$2 token verify -data $3 -role $4 -name "$5" < "$6" >/dev/null 2>&1; then
		return 1
	fi
	[ -d "$(dirname "$6")" ] || install -d -m 700 "$(dirname "$6")" # an existing directory keeps its mode
	(umask 077; jexec $1 /usr/local/bin/$2 token create -data $3 -role $4 -name "$5" > "$6.new") || { echo "$2: cannot issue a $4 token" >&2; exit 1; }
	if [ -n "${7:-}" ]; then
		jexec ${7%%:*} chown ${7#*:} "${6#$J/${7%%:*}}.new"
	fi
	mv "$6.new" "$6"
	echo "$2: issued a $4 token for $5 -> $6"
}
