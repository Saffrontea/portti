#!/bin/sh
# CI in the build jail: static checks and tests of this repo and nbtls, on the working
# trees as they are here (new files included, ignored ones not). Run on the dev machine:
#   ./ci.sh [lint|test]     (default: both)
# It has its own copy in the jail (/root/ci), so it neither sees nor disturbs what
# sync-src.sh put into /root/src for a deploy. Nothing is installed or restarted.
# Every part runs even when an earlier one failed; exit status 1 if any did.
set -eu
cd "$(dirname "$0")"
. ./dev-env.sh
NBTLS_DIR=${NBTLS_DIR:-../nbtls}
what=${1:-all}
case $what in all | lint | test) ;; *) echo "usage: ci.sh [lint|test]" >&2; exit 2 ;; esac

B=/usr/local/jails/containers/build/root/ci
ssh "$LAB_HOST" "$LAB_SUDO mkdir -p $B/portti $B/nbtls"
# One run at a time, and no sync into the tree of a running one (lockf on the host).
lock="$LAB_SUDO lockf -k -t 0 /var/run/portti-ci.lock"
# what .gitignore names (target/, bin/, *.local.*) is neither sent nor deleted there
# Compared by content, and a changed file gets the time it arrives there, not the one it
# has here: cargo rebuilds what is newer than its last build, and an edit made while the
# previous run was still building would look older (tested stale, without a word).
for r in . "$NBTLS_DIR"; do
	case $r in .) d=portti ;; *) d=nbtls ;; esac
	rsync -rlpc --delete --exclude /.git --filter=':- .gitignore' --rsync-path="$lock rsync" "$r/" "$LAB_HOST:$B/$d/"
done
# nice: the lab's services share the host
exec ssh "$LAB_HOST" "$lock jexec build nice -n 10 sh /root/ci/portti/lab/ci-jail.sh $what"
