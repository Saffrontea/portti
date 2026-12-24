#!/bin/sh
# Build the client: Rust core (static lib) + Go CLI linked against it.
#   ./build.sh [test]     (test: cargo test, go vet and go test before building)
# The core's SHA-256 is stamped into the binary (-X): it also forces Go to
# relink when only the Rust side changed (Go's cache does not see the .a).
set -eu
cd "$(dirname "$0")"
# the library the CLI links: without GotaTun; the daemons: with it (separate
# target dir, so the two feature sets do not keep rebuilding each other)
(cd core && { [ "${1:-}" != test ] || cargo test --release -q; } && cargo build --release -q --lib &&
	CARGO_TARGET_DIR=target/daemons cargo build --release -q --features gotatun --bins)
lib=core/target/release/libportti_client_core.a
if command -v sha256 >/dev/null; then h=$(sha256 -q $lib); else h=$(sha256sum $lib | cut -d' ' -f1); fi
h=$(echo "$h" | cut -c1-16)
cd cli
export CGO_ENABLED=1
[ "${1:-}" != test ] || go vet ./...
[ "${1:-}" != test ] || go test -count=1 -ldflags "-X portti/client/cli/core.LibHash=$h" ./...
go build -trimpath -ldflags "-X portti/client/cli/core.LibHash=$h" -o bin/ptclient .
echo "built cli/bin/ptclient (core lib $h), core/target/daemons/release/portti-netd, portti-agent (with gotatun)"
