#!/bin/sh
# Mirror source trees and the lab-host-side scripts into the build jail.
#   sync-src.sh [-n] [tree ...]     (default: every tree; -n etc. go to rsync)
# Trees: client catdb ptctl ptproxy ptlog lab (this repo, to /root/src; lab/host is for the
# host's ~/bin and is not sent) and nbtls nbtls-rs nbtls-quinn (the nbtls repo at $NBTLS_DIR, default
# ../nbtls, to /root/nbtls; ptproxy's path dependencies are ../../nbtls/...).
# rsync --delete: files removed here disappear there too. Build outputs (target,
# Go bin/ and appsrv, Zig caches, lockfiles made there) are excluded: neither sent nor deleted.
# Compared by content, and a changed file gets the time it arrives there, not the one it
# has here: cargo rebuilds what is newer than its last build, and an edit made here while
# that build ran would look older and be silently skipped. Arrival times come from the lab
# host's clock, which falls behind when the VM is suspended (an edit would then look older
# than an earlier build): a skew is refused.
set -eu
B=/usr/local/jails/containers/build/root
cd "$(dirname "$0")"
. ./dev-env.sh
NBTLS_DIR=${NBTLS_DIR:-../nbtls}

opts=""
trees=""
for a in "$@"; do
	case $a in -*) opts="$opts $a" ;; *) trees="$trees $a" ;; esac
done
[ -n "$trees" ] || trees="client catdb ptctl ptproxy ptlog lab nbtls nbtls-rs nbtls-quinn"

src=""
nb=""
for t in $trees; do
	case $t in
	nbtls | nbtls-rs | nbtls-quinn) nb="$nb ./$t" ;;
	client | catdb | ptctl | ptproxy | ptlog | lab) src="$src ./$t" ;;
	*) echo "sync-src: unknown tree: $t" >&2; exit 2 ;;
	esac
done

skew=$(($(ssh "$LAB_HOST" date +%s) - $(date +%s)))
if [ ${skew#-} -gt 5 ]; then
	echo "sync-src: $LAB_HOST clock is ${skew}s off (ntpd on $LAB_HOST: service ntpd status)" >&2
	exit 1
fi

if [ -n "$src" ]; then
	# shellcheck disable=SC2086
	rsync -rlpcR --no-implied-dirs --delete $opts \
		--exclude target --exclude /client/cli/bin --exclude /ptctl/bin --exclude /lab/host --exclude /lab/jails/dc/appsrv/appsrv \
		--rsync-path="$LAB_SUDO rsync" $src "$LAB_HOST:$B/src/"
fi
if [ -n "$nb" ]; then
	# shellcheck disable=SC2086
	(cd "$NBTLS_DIR" && rsync -rlpcR --no-implied-dirs --delete $opts \
		--exclude target --exclude /nbtls/.zig-cache --exclude /nbtls/zig-out --exclude /nbtls-quinn/Cargo.lock --exclude /nbtls/oracle/Cargo.lock \
		--rsync-path="$LAB_SUDO rsync" $nb "$LAB_HOST:$B/nbtls/")
fi
