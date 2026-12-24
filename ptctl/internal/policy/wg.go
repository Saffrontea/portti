package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// RelayAddr is Relay parsed (zero if unset).
func (w *WireGuard) RelayAddr() netip.AddrPort {
	ap, _ := netip.ParseAddrPort(w.Relay)
	return ap
}

// PoolPrefix is Pool parsed (zero if unset).
func (w *WireGuard) PoolPrefix() netip.Prefix {
	p, _ := netip.ParsePrefix(w.Pool)
	return p
}

func parseV4(s, what string) (string, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || !a.Is4() {
		return "", fmt.Errorf("policy: %s %q: want an IPv4 address", what, s)
	}
	return a.String(), nil
}

func (w *WireGuard) normalize() error {
	var err error
	if w.Pool != "" {
		p, perr := netip.ParsePrefix(strings.TrimSpace(w.Pool))
		if perr != nil || !p.Addr().Is4() || p.Bits() > 24 || p.Bits() < 8 {
			return fmt.Errorf("policy: wireguard.pool %q: want an IPv4 /8../24", w.Pool)
		}
		w.Pool = p.Masked().String()
	}
	if w.EndpointHost != "" {
		if w.EndpointHost, err = parseV4(w.EndpointHost, "wireguard.endpoint_host"); err != nil {
			return err
		}
	}
	if w.ConnectorHost != "" {
		if w.ConnectorHost, err = parseV4(w.ConnectorHost, "wireguard.connector_host"); err != nil {
			return err
		}
	}
	if (w.NatInside == "") != (w.NatPublic == "") {
		return errors.New("policy: wireguard.nat_inside and nat_public go together")
	}
	if w.NatInside != "" {
		pr, err := netip.ParsePrefix(strings.TrimSpace(w.NatInside))
		a, err2 := netip.ParseAddr(strings.TrimSpace(w.NatPublic))
		if err != nil || err2 != nil || !pr.Addr().Is4() || !a.Is4() {
			return fmt.Errorf("policy: wireguard.nat_inside %q / nat_public %q: want an IPv4 prefix and address", w.NatInside, w.NatPublic)
		}
		w.NatInside, w.NatPublic = pr.Masked().String(), a.String()
	}
	if w.Relay != "" {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(w.Relay))
		if err != nil || !ap.Addr().Is4() || ap.Port() < 1024 || ap.Port() > 65000 {
			return fmt.Errorf("policy: wireguard.relay %q: want IPv4:port (1024..65000, the first of the relay's ports)", w.Relay)
		}
		w.Relay = ap.String()
	}
	return nil
}

func (w *OrgWireGuard) normalize(p *Policy, g *globalSeen) error {
	if w.Net == "" {
		if w.Ifname != "" || w.Port != 0 || w.DNS != "" {
			return errors.New("policy: wireguard: ifname/port/dns need net")
		}
		return nil
	}
	pr, err := netip.ParsePrefix(strings.TrimSpace(w.Net))
	if err != nil || !pr.Addr().Is4() || pr.Bits() > 30 || pr.Bits() < 16 {
		return fmt.Errorf("policy: wireguard.net %q: want an IPv4 /16../30", w.Net)
	}
	w.Net = pr.Masked().String()
	if p.WireGuard.EndpointHost == "" {
		return errors.New("policy: wireguard.net needs the top-level wireguard.endpoint_host")
	}
	if !ifnameRe.MatchString(w.Ifname) {
		return fmt.Errorf("policy: wireguard.ifname %q: want pt<number>", w.Ifname)
	}
	if g.ifname[w.Ifname] {
		return fmt.Errorf("policy: wireguard.ifname %s is used by another org", w.Ifname)
	}
	g.ifname[w.Ifname] = true
	if w.Port < 1024 || w.Port > 65535 {
		return fmt.Errorf("policy: wireguard.port %d: want 1024..65535", w.Port)
	}
	if g.port[w.Port] {
		return fmt.Errorf("policy: wireguard.port %d is used by another org", w.Port)
	}
	g.port[w.Port] = true
	if ra := p.WireGuard.RelayAddr(); ra.IsValid() && w.Port >= int(ra.Port()) && w.Port < int(ra.Port())+2*MaxRelayPairs {
		return fmt.Errorf("policy: wireguard.port %d is in the relay's port range", w.Port)
	}
	if w.DNS != "" {
		if w.DNS, err = parseV4(w.DNS, "wireguard.dns"); err != nil {
			return err
		}
	}
	return nil
}

// Prefix is the org's tunnel net (zero if it has none).
func (o *Org) Prefix() netip.Prefix {
	p, _ := netip.ParsePrefix(o.WireGuard.Net)
	return p
}

// Gateway is the gateway's own address on the org's tunnel: the first host.
func (o *Org) Gateway() netip.Addr {
	return o.Prefix().Addr().Next()
}

// Endpoint is where the org's devices reach its tunnel ("" without one).
func (o *Org) Endpoint() string {
	if o.WireGuard.Net == "" || o.p == nil {
		return ""
	}
	return netip.AddrPortFrom(netip.MustParseAddr(o.p.WireGuard.EndpointHost), uint16(o.WireGuard.Port)).String()
}

// ConnectorEndpoint is where the org's app connectors reach its tunnel.
func (o *Org) ConnectorEndpoint() string {
	if o.WireGuard.Net == "" || o.p == nil {
		return ""
	}
	h := o.p.WireGuard.ConnectorHost
	if h == "" {
		h = o.p.WireGuard.EndpointHost
	}
	return netip.AddrPortFrom(netip.MustParseAddr(h), uint16(o.WireGuard.Port)).String()
}

// NextWgAddress returns the lowest free host address in the org's tunnel
// net (skipping the network address, the gateway and the broadcast address).
func (o *Org) NextWgAddress() (netip.Addr, error) {
	pre := o.Prefix()
	if !pre.IsValid() {
		return netip.Addr{}, errors.New("the org has no tunnel (wireguard.net)")
	}
	used := map[netip.Addr]bool{pre.Addr(): true, o.Gateway(): true}
	for _, d := range o.Devices {
		if a, err := netip.ParseAddr(d.IP); err == nil {
			used[a] = true
		}
	}
	for _, c := range o.Connectors {
		if a, err := netip.ParseAddr(c.IP); err == nil {
			used[a] = true
		}
	}
	for _, s := range o.Sites {
		if a, err := netip.ParseAddr(s.IP); err == nil {
			used[a] = true
		}
	}
	for a := o.Gateway().Next(); pre.Contains(a); a = a.Next() {
		if !pre.Contains(a.Next()) {
			break // broadcast
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("the org's tunnel net is full")
}

// KeyInUse reports whether a WireGuard public key is registered anywhere
// (device, connector or wg site of any org).
func (p *Policy) KeyInUse(key string) bool {
	if o, _ := p.DeviceByKey(key); o != nil {
		return true
	}
	if o, _ := p.ConnectorByKey(key); o != nil {
		return true
	}
	o, _ := p.WgSite(key)
	return o != nil
}

// DeviceByKey finds the device registered with a WireGuard public key.
func (p *Policy) DeviceByKey(key string) (*Org, *Device) {
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for j := range o.Devices {
			if o.Devices[j].WgKey == key {
				return o, &o.Devices[j]
			}
		}
	}
	return nil, nil
}

// ConnectorByKey finds the connector registered with a WireGuard public key.
func (p *Policy) ConnectorByKey(key string) (*Org, *Connector) {
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for j := range o.Connectors {
			if o.Connectors[j].WgKey == key {
				return o, &o.Connectors[j]
			}
		}
	}
	return nil, nil
}

// OrgTunnel is what ptctl assigns a new org: interface, net, port.
type OrgTunnel struct {
	Ifname string
	Net    string
	Port   int
}

// FirstOrgPort is the lowest UDP port handed to org tunnels (51820/51821
// are the lab's older tunnels).
const FirstOrgPort = 51830

// NextOrgTunnel picks a free interface name, a free /24 of wireguard.pool
// and a free port for a new org.
func (p *Policy) NextOrgTunnel() (OrgTunnel, error) {
	pool := p.WireGuard.PoolPrefix()
	if !pool.IsValid() || p.WireGuard.EndpointHost == "" {
		return OrgTunnel{}, errors.New("wireguard.pool and wireguard.endpoint_host are needed to give orgs tunnels")
	}
	names, ports := map[string]bool{}, map[int]bool{}
	var nets []netip.Prefix
	for _, o := range p.Orgs {
		names[o.WireGuard.Ifname] = true
		ports[o.WireGuard.Port] = true
		if n := o.Prefix(); n.IsValid() {
			nets = append(nets, n)
		}
	}
	var t OrgTunnel
	for i := 1; ; i++ {
		if n := fmt.Sprintf("pt%d", i); !names[n] {
			t.Ifname = n
			break
		}
	}
	ra := p.WireGuard.RelayAddr()
	for port := FirstOrgPort; port <= 65535; port++ {
		if !ports[port] && !(ra.IsValid() && port >= int(ra.Port()) && port < int(ra.Port())+2*MaxRelayPairs) {
			t.Port = port
			break
		}
	}
	if t.Port == 0 {
		return OrgTunnel{}, errors.New("no free port for an org tunnel")
	}
	for a := pool.Addr(); pool.Contains(a); {
		cand := netip.PrefixFrom(a, 24)
		free := true
		for _, n := range nets {
			if n.Overlaps(cand) {
				free = false
			}
		}
		if free {
			t.Net = cand.String()
			return t, nil
		}
		b := a.As4()
		if b[2] == 255 {
			if b[1] == 255 {
				break
			}
			b[1]++
			b[2] = 0
		} else {
			b[2]++
		}
		a = netip.AddrFrom4(b)
	}
	return OrgTunnel{}, errors.New("wireguard.pool is full")
}

// NextFIB is the lowest FIB no org uses yet (FIB 0 is the gateway's own
// table: orgs are put there only explicitly).
func (p *Policy) NextFIB() int {
	used := map[int]bool{}
	for _, o := range p.Orgs {
		used[o.FIB] = true
	}
	for f := 1; f <= MaxFIB; f++ {
		if !used[f] {
			return f
		}
	}
	return -1
}
