#!/bin/sh
# Run on the lab host as root: install portti Root CA into the trust store of the given jails ("MDM").
# usage: trust-portti-root.sh <jail> [<jail> ...]
set -eu
[ $# -ge 1 ] || { echo "usage: $0 <jail> ..." >&2; exit 2; }
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
fetch -qo "$tmp" http://10.0.0.3:8080/api/ca/root.pem
openssl x509 -in "$tmp" -noout -subject -fingerprint -sha256
for j in "$@"; do
  d=/usr/local/jails/containers/$j/usr/local/share/certs
  install -d "$d"
  install -m 644 "$tmp" "$d/portti-root.pem"
  jexec "$j" certctl rehash
  echo "$j: installed $d/portti-root.pem"
done
