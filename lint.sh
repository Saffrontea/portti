#!/bin/sh
# Static checks: gofmt, go vet, rustfmt, clippy (which includes cargo check).
# Warnings are errors. Needs the nbtls repo next to this one. ptproxy (Capsicum) is
# FreeBSD only: elsewhere it is only checked for format.
set -eu
cd "$(dirname "$0")"
step() { printf '\n== %s\n' "$*"; }
# clippy DIR [cargo args]
clippy() {
	d=$1; shift
	step "clippy $d $*"
	(cd "$d" && cargo clippy -q --locked --all-targets "$@" -- -D warnings)
}

for m in ptctl client/cli lab/jails/dc/appsrv; do
	step "gofmt, go vet $m"
	bad=$(gofmt -l $m)
	[ -z "$bad" ] || { echo "not gofmt'ed: $bad" >&2; exit 1; }
	(cd $m && go vet ./...)
done

for c in catdb ptlog client/core ptproxy ptproxy/middleware/api ptproxy/middleware/dlp ptproxy/middleware/via; do
	step "rustfmt $c"
	(cd $c && cargo fmt --all --check)
done

clippy catdb
clippy ptlog --workspace
clippy client/core                # the library the CLI links: without gotatun
clippy client/core --all-features # the daemons
for m in api dlp via; do clippy ptproxy/middleware/$m; done
if [ "$(uname -s)" = FreeBSD ]; then
	clippy ptproxy --all-features
	clippy ptproxy --no-default-features # without dlp: its own branches
else
	step "skip clippy ptproxy ($(uname -s))"
fi
step "all passed"
