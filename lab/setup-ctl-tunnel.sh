#!/bin/sh
# Run on the lab host as root: the control-plane WireGuard mesh for all control-plane
# traffic (ptproxy -> ptauth / ptorg, ptagent -> ptctl / ptorg, ptorg -> ptctl /
# ptauth). Keys are generated inside each jail; only public keys cross.
# Idempotent. Every node has every other as a peer (one /32 each).
#
#   ptgw  wg1 10.3.0.1/24 (endpoint 10.0.0.2:51821)
#   ptcp  wg1 10.3.0.2/24 (endpoint 10.0.0.3:51821)
#   ptorg wg1 10.3.0.3/24 (endpoint 10.0.0.8:51821)
#
# ptcp and ptorg also get rfc1122_strong_es, so their tunnel addresses are
# reachable only through wg1.
set -eu
. "$(dirname "$0")/lablib.sh"
S=$J/build/root/src
PORT=51821
NODES="ptgw:10.3.0.1:10.0.0.2 ptcp:10.3.0.2:10.0.0.3 ptorg:10.3.0.3:10.0.0.8"
kldstat -q -m if_wg || { echo "if_wg not loaded on the host" >&2; exit 1; }

key() { # jail -> public key (private key created once, stays in the jail)
	jexec $1 sh -c 'install -d -m 700 /usr/local/etc/porttiwg; f=/usr/local/etc/porttiwg/wg1.key;
		[ -s $f ] || (umask 077; wg genkey > $f); wg pubkey < $f'
}
pubs=""
for n in $NODES; do
	j=${n%%:*}
	pubs="$pubs $j=$(key $j)"
done
pub() { for p in $pubs; do if [ "${p%%=*}" = "$1" ]; then echo "${p#*=}"; fi; done; }
for n in $NODES; do
	j=${n%%:*} rest=${n#*:}
	addr=${rest%%:*}
	peers=""
	for m in $NODES; do
		k=${m%%:*} r=${m#*:}
		[ "$k" = "$j" ] && continue
		peers="$peers\n[Peer]\nPublicKey = $(pub $k)\nAllowedIPs = ${r%%:*}/32\nEndpoint = ${r#*:}:$PORT\nPersistentKeepalive = 25\n"
	done
	jexec $j sh -c "umask 077; printf '[Interface]\nPrivateKey = %s\nListenPort = $PORT\n$peers' \"\$(cat /usr/local/etc/porttiwg/wg1.key)\" > /usr/local/etc/porttiwg/wg1.conf"
	install -d $J/$j/usr/local/etc/rc.d
	install -m 555 $S/lab/jails/common/porttiwg.rc $J/$j/usr/local/etc/rc.d/porttiwg
	strong=NO
	[ $j = ptgw ] || strong=YES
	jexec $j sysrc -q porttiwg_enable=YES porttiwg_addr=$addr/24 porttiwg_strong_es=$strong >/dev/null
	jexec $j service porttiwg restart
done
# every node reaches every other (handshakes are made on the first packet)
for n in $NODES; do
	j=${n%%:*}
	for m in $NODES; do
		k=${m%%:*} r=${m#*:}
		[ "$k" = "$j" ] && continue
		jexec $j ping -q -c 1 -t 3 ${r%%:*} >/dev/null || { echo "$j cannot reach $k over wg1" >&2; exit 1; }
	done
	echo "$j: reaches the others over wg1"
done
