#!/bin/sh
# In the build jail, started by ci.sh: ci-jail.sh all|lint|test
# Parts run one after the other: the host is small, and nbtls's socket tests share its mbufs.
set -u
cd "$(dirname "$0")/../.."
export CARGO_TERM_COLOR=never CARGO_INCREMENTAL=0
log=/var/log/portti-ci
mkdir -p $log
failed=
# part NAME DIR COMMAND: output to $log/NAME.log; shown only when it fails
part() {
	t=$(date +%s)
	if (cd "$2" && sh -ec "$3") >$log/$1.log 2>&1 </dev/null; then r=ok; else r=FAILED; failed="$failed $1"; fi
	printf '%-7s %-14s %4d s\n' $r $1 $(($(date +%s) - t))
	[ $r = ok ] || { tail -n 60 $log/$1.log; echo "(all of it: build:$log/$1.log)"; }
}
if [ "$1" != test ]; then
	part nbtls-lint nbtls ./lint.sh
	part portti-lint portti ./lint.sh
fi
if [ "$1" != lint ]; then
	part nbtls nbtls/nbtls 'sh ci.sh'
	part nbtls-rs nbtls/nbtls-rs 'cargo test --release --locked --all-features'
	part nbtls-quinn nbtls/nbtls-quinn 'cargo test --release'
	# the release library is what ptctl links; -count=1: go does not see changes inside it
	part catdb portti/catdb 'cargo test --release --locked; cargo build --release --locked'
	part ptctl portti/ptctl 'go test -count=1 ./...'
	part ptlog portti/ptlog 'cargo test --release --locked --workspace'
	part client portti/client './build.sh test'
	part dlp portti/ptproxy/middleware/dlp 'cargo test --release --locked'
	part ptproxy portti/ptproxy 'cargo test --release --locked'
	part ptproxy-mw portti/ptproxy 'cargo test --release --locked --all-features'
fi
[ -z "$failed" ] || { echo "failed:$failed"; exit 1; }
echo "all passed"
