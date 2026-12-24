package policy

// The encrypted relay: an explicit, per-app fallback for direct apps when no
// peer-to-peer path works. It sits on the gateway's public address and only
// moves UDP datagrams between the two observed WireGuard endpoints of a
// device ⇄ connector pair; it holds no WireGuard key, so it carries
// ciphertext it cannot read and cannot inject into. Nothing reaches it
// implicitly: a device is only told about it for apps with relay "encrypted".
//
// Ports: each pair owns one of MaxRelayPairs slots; slot i is first+2i on the
// device side and first+2i+1 on the connector side. The slot comes from a hash
// of the pair (org, device key, connector key), not from its position in a
// list, so adding or removing a pair leaves the others' ports alone (each
// change of ports costs both ends a re-handshake). Only pairs whose hashes
// collide share a run of slots and are placed by linear probing in a fixed
// order; with n pairs, a change moves another pair with probability about
// n/MaxRelayPairs. A datagram is forwarded only when it
// comes from the endpoint the gateway itself observed for that side (from
// authenticated WireGuard sessions), so a third party cannot attach.

import (
	"hash/fnv"
	"net/netip"
	"sort"
)

// MaxRelayPairs is the number of pairs for which org tunnel ports are reserved.
const MaxRelayPairs = 256

type RelayPair struct {
	Name          string `json:"name"`
	Org           string `json:"org"` // org id
	ConnectorName string `json:"connector"`
	Device        string `json:"device_key"`
	Connector     string `json:"connector_key"`
	DevicePort    int    `json:"device_port"`    // the device sends here
	ConnectorPort int    `json:"connector_port"` // the connector sends here
	DeviceAddr    string `json:"device_addr"`    // observed endpoint ("" = not seen: dropped)
	ConnectorAddr string `json:"connector_addr"`
}

// RelayTable is what the relay process runs from.
type RelayTable struct {
	Listen string      `json:"listen"`
	Pairs  []RelayPair `json:"pairs"`
}

// relayConnectors: connectors of the org whose direct apps allow the relay.
func (o *Org) relayConnectors() map[string]bool {
	out := map[string]bool{}
	for _, a := range o.PrivateApps {
		if a.Mode == ModeDirect && a.Relay == RelayEncrypted {
			out[a.Connector] = true
		}
	}
	return out
}

// relayHome is a pair's preferred slot.
func relayHome(org, dev, con string) int {
	h := fnv.New64a()
	for _, s := range []string{org, dev, con} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return int(h.Sum64() % MaxRelayPairs)
}

// relayCandidates: every device ⇄ connector pair the relay would carry, of all
// orgs, without ports or endpoints. A pair never spans orgs.
func (p *Policy) relayCandidates() []RelayPair {
	var out []RelayPair
	for oi := range p.Orgs {
		o := &p.Orgs[oi]
		for n := range o.relayConnectors() {
			c := o.Connector(n)
			if c == nil || c.WgKey == "" {
				continue
			}
			for i := range o.Devices {
				d := &o.Devices[i]
				u := o.User(d.User)
				if d.WgKey == "" || u == nil {
					continue
				}
				for _, a := range o.PrivateApps {
					if a.Mode == ModeDirect && a.Connector == n && IdentityMatch(a.Users, a.Groups, u) {
						out = append(out, RelayPair{Name: d.User + " " + d.IP + " <-> " + n, Org: o.ID, ConnectorName: n, Device: d.WgKey, Connector: c.WgKey})
						break
					}
				}
			}
		}
	}
	return out
}

// Relay lists the relay's pairs (of all orgs: one relay, one port range),
// ordered by port, with the endpoints observed so far.
func (p *Policy) Relay(eps Endpoints) RelayTable {
	t := RelayTable{Pairs: []RelayPair{}}
	ra := p.WireGuard.RelayAddr()
	if !ra.IsValid() {
		return t
	}
	t.Listen = ra.Addr().String()
	type cand struct {
		home int
		pr   RelayPair
	}
	var cs []cand
	for _, pr := range p.relayCandidates() {
		cs = append(cs, cand{relayHome(pr.Org, pr.Device, pr.Connector), pr})
	}
	// Probing order: by preferred slot, then by identity. A pair only ever
	// moves when another pair's run reaches its preferred slot.
	sort.Slice(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.home != b.home {
			return a.home < b.home
		}
		if a.pr.Org != b.pr.Org {
			return a.pr.Org < b.pr.Org
		}
		if a.pr.Device != b.pr.Device {
			return a.pr.Device < b.pr.Device
		}
		return a.pr.Connector < b.pr.Connector
	})
	var used [MaxRelayPairs]bool
	for i, c := range cs {
		if i == MaxRelayPairs {
			break // Normalize rejects configurations exceeding MaxRelayPairs
		}
		slot := c.home
		for used[slot] {
			slot = (slot + 1) % MaxRelayPairs
		}
		used[slot] = true
		pr := c.pr
		pr.DevicePort = int(ra.Port()) + 2*slot
		pr.ConnectorPort = pr.DevicePort + 1
		pr.DeviceAddr, pr.ConnectorAddr = eps[pr.Device], eps[pr.Connector]
		t.Pairs = append(t.Pairs, pr)
	}
	sort.Slice(t.Pairs, func(i, j int) bool { return t.Pairs[i].DevicePort < t.Pairs[j].DevicePort })
	return t
}

// relayFor: the pair's relay endpoints as each side sends to them.
func (t RelayTable) relayFor(dev, con string) (forDevice, forConnector string) {
	a, err := netip.ParseAddr(t.Listen)
	if err != nil {
		return "", ""
	}
	for _, pr := range t.Pairs {
		if pr.Device == dev && pr.Connector == con {
			return netip.AddrPortFrom(a, uint16(pr.DevicePort)).String(), netip.AddrPortFrom(a, uint16(pr.ConnectorPort)).String()
		}
	}
	return "", ""
}
