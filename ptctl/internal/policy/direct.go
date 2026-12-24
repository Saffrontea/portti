package policy

// Direct (peer-to-peer) Private Access: what the control plane hands each
// side. A device gets the connectors of the direct apps its owner may use as
// WireGuard peers (allowed IPs = those apps' addresses only); a connector gets
// those devices as peers (allowed IP = the device's tunnel address) and the
// per-device firewall rules it must enforce, since nothing central sees the
// traffic.
//
// Endpoints are what the gateway observed: wg endpoints of its own peers, and
// — the gateway being the NAT in front of corp — the mapping its NAT made for
// a device's flow to a connector (key "<device key>|<connector key>"). The
// connector answers to that mapping, which is exactly what the NAT expects
// back. Without one yet, the guess is the NAT's public address with the same
// port (right only for port-preserving NATs).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"sort"
)

type DirectPeer struct {
	PublicKey  string   `json:"public_key"`
	Endpoint   string   `json:"endpoint,omitempty"` // empty = not seen yet: no peer-to-peer until it is
	AllowedIPs []string `json:"allowed_ips"`
	Keepalive  int      `json:"keepalive"`
	// Relay: where to send instead when peer-to-peer does not work; only for
	// apps the admin allowed the encrypted relay. Empty = no fallback.
	Relay string `json:"relay,omitempty"`
	// Connector side: the path the device last reported for this pair
	// (direct | relay | "" unknown) and when (unix seconds); the device
	// decides its own, the connector follows it back to direct only on a
	// report newer than its own move to the relay.
	Path   string `json:"path,omitempty"`
	PathAt int64  `json:"path_at,omitempty"`
	// The direct apps this peer carries (for status: which app is affected).
	Apps []string `json:"apps"`
	// The peer's own tunnel address: heartbeats (ICMP echo through the
	// tunnel) go there, so liveness is a round trip on the path in use.
	TunnelIP string `json:"tunnel_ip"`
	// For logs / status: who this is.
	Name string `json:"name"`
}

type DirectRule struct {
	Src   string   `json:"src"` // device tunnel address
	Dst   []string `json:"dst"`
	Proto string   `json:"proto"`
	Ports []int    `json:"ports"`
	App   string   `json:"app"`
}

type DirectConfig struct {
	Version string       `json:"version"`
	Role    string       `json:"role"` // device | connector | none
	Peers   []DirectPeer `json:"peers"`
	Rules   []DirectRule `json:"rules,omitempty"` // connector only
	// Device only: every private app the owner may use, so the client can
	// say per app how it is reached (or why not).
	Apps []AppInfo `json:"apps,omitempty"`
	// Device only: the resolver to use while the tunnel is up (private app
	// names are answered there, per device).
	DNS string `json:"dns,omitempty"`
}

type AppInfo struct {
	Name      string   `json:"name"`
	Mode      string   `json:"mode"`
	Hosts     []string `json:"hosts,omitempty"`
	Addrs     []string `json:"addrs"`
	Ports     []int    `json:"ports"`
	Proto     string   `json:"proto"`
	Connector string   `json:"connector"`
	Relay     bool     `json:"relay"`
}

// Keepalive of direct peers: each side then hears from the other at least
// this often while the path works, which is the client's liveness signal.
const DirectKeepalive = 5

// Observed endpoints: WireGuard public key -> "ip:port" as the gateway sees
// it, and "<device key>|<connector key>" -> the NAT mapping of that flow.
type Endpoints map[string]string

// Paths: which path each device ⇄ connector pair is on, as the device
// reported it (key MappingKey(device, connector)): direct | relay.
type Paths map[string]PathSeen

type PathSeen struct {
	Path string
	At   int64 // unix seconds of the report
}

// MappingKey names the NAT mapping of a device's flow to a connector.
func MappingKey(device, connector string) string { return device + "|" + connector }

// publicCandidate turns an observed endpoint into the address the other side
// should use: behind the gateway's NAT (corp, or any private source the
// gateway saw) it is the gateway's public address with the same port.
func publicCandidate(observed string, natPublic string, corpNet netip.Prefix) string {
	ap, err := netip.ParseAddrPort(observed)
	if err != nil {
		return ""
	}
	if corpNet.IsValid() && corpNet.Contains(ap.Addr()) && natPublic != "" {
		return netip.AddrPortFrom(netip.MustParseAddr(natPublic), ap.Port()).String()
	}
	return ap.String()
}

// Direct computes the peer-to-peer configuration for a WireGuard key (a
// device or connector of any org), using the policy's description of the
// gateway's NAT.
func (p *Policy) Direct(key string, eps Endpoints, paths Paths) DirectConfig {
	inside, _ := netip.ParsePrefix(p.WireGuard.NatInside)
	return p.directFor(key, eps, paths, p.WireGuard.NatPublic, inside)
}

// DirectFor computes the peer-to-peer configuration for the WireGuard key.
// natPublic = the gateway's public address, corpNet = the network behind its NAT.
func (p *Policy) DirectFor(key string, eps Endpoints, natPublic string, corpNet netip.Prefix) DirectConfig {
	return p.directFor(key, eps, nil, natPublic, corpNet)
}

func (p *Policy) directFor(key string, eps Endpoints, paths Paths, natPublic string, corpNet netip.Prefix) DirectConfig {
	o, dev := p.DeviceByKey(key)
	var con *Connector
	if o == nil {
		o, con = p.ConnectorByKey(key)
	}
	if o == nil {
		return finishDirect(DirectConfig{Role: "none", Peers: []DirectPeer{}})
	}
	return o.directFor(p.Relay(eps), key, dev, con, eps, paths, natPublic, corpNet)
}

func (o *Org) directFor(relay RelayTable, key string, dev *Device, con *Connector, eps Endpoints, paths Paths, natPublic string, corpNet netip.Prefix) DirectConfig {
	cfg := DirectConfig{Role: "none", Peers: []DirectPeer{}}
	switch {
	case dev != nil:
		cfg.Role = "device"
		cfg.DNS = o.WireGuard.DNS
		u := o.User(dev.User)
		byConn := map[string][]string{}
		appsOf := map[string][]string{}
		for i := range o.PrivateApps {
			a := &o.PrivateApps[i]
			if u == nil || !IdentityMatch(a.Users, a.Groups, u) {
				continue
			}
			cfg.Apps = append(cfg.Apps, AppInfo{Name: a.Name, Mode: a.Mode, Hosts: a.Hosts, Addrs: a.Addrs, Ports: a.Ports,
				Proto: a.Proto, Connector: a.Connector, Relay: a.Relay == RelayEncrypted})
			if a.Mode == ModeDirect {
				byConn[a.Connector] = append(byConn[a.Connector], a.Addrs...)
				appsOf[a.Connector] = append(appsOf[a.Connector], a.Name)
			}
		}
		for name, addrs := range byConn {
			c := o.Connector(name)
			sort.Strings(addrs)
			rd, _ := relay.relayFor(key, c.WgKey)
			cfg.Peers = append(cfg.Peers, DirectPeer{Name: "connector " + name, PublicKey: c.WgKey,
				Endpoint: publicCandidate(eps[c.WgKey], natPublic, corpNet), AllowedIPs: append(uniq(addrs), c.IP+"/32"), Keepalive: DirectKeepalive,
				Relay: rd, Apps: appsOf[name], TunnelIP: c.IP})
		}
	case con != nil:
		cfg.Role = "connector"
		peers := map[string]*DirectPeer{}
		for i := range o.PrivateApps {
			a := &o.PrivateApps[i]
			if a.Mode != ModeDirect || a.Connector != con.Name {
				continue
			}
			for j := range o.Devices {
				d := &o.Devices[j]
				u := o.User(d.User)
				if d.WgKey == "" || u == nil || !IdentityMatch(a.Users, a.Groups, u) {
					continue
				}
				if peers[d.WgKey] == nil {
					ep := eps[MappingKey(d.WgKey, con.WgKey)]
					if ep == "" {
						ep = publicCandidate(eps[d.WgKey], natPublic, corpNet)
					}
					_, rc := relay.relayFor(d.WgKey, con.WgKey)
					seen := paths[MappingKey(d.WgKey, con.WgKey)]
					if rc == "" {
						seen = PathSeen{}
					}
					peers[d.WgKey] = &DirectPeer{Name: d.User + " " + d.IP, PublicKey: d.WgKey,
						Endpoint: ep, AllowedIPs: []string{d.IP + "/32"}, Keepalive: DirectKeepalive, Relay: rc,
						Path: seen.Path, PathAt: seen.At, Apps: []string{}, TunnelIP: d.IP}
				}
				peers[d.WgKey].Apps = append(peers[d.WgKey].Apps, a.Name)
				cfg.Rules = append(cfg.Rules, DirectRule{Src: d.IP, Dst: a.Addrs, Proto: a.Proto, Ports: a.Ports, App: a.Name})
			}
		}
		for _, pr := range peers {
			cfg.Peers = append(cfg.Peers, *pr)
		}
	}
	return finishDirect(cfg)
}

// finishDirect sorts a configuration and stamps its version (a hash of the
// content: the client applies a new one only when it changes).
func finishDirect(cfg DirectConfig) DirectConfig {
	sort.Slice(cfg.Peers, func(i, j int) bool { return cfg.Peers[i].PublicKey < cfg.Peers[j].PublicKey })
	sort.Slice(cfg.Rules, func(i, j int) bool { return cfg.Rules[i].App+cfg.Rules[i].Src < cfg.Rules[j].App+cfg.Rules[j].Src })
	b, _ := json.Marshal(struct {
		R string
		P []DirectPeer
		X []DirectRule
		A []AppInfo
		D string
	}{cfg.Role, cfg.Peers, cfg.Rules, cfg.Apps, cfg.DNS})
	h := sha256.Sum256(b)
	cfg.Version = hex.EncodeToString(h[:8])
	return cfg
}

func uniq(xs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

// DirectConnectors lists the connectors (of any org) that serve some direct
// app: the gateway lets devices reach their endpoints over UDP.
func (p *Policy) DirectConnectors() []*Connector {
	var out []*Connector
	for k := range p.Orgs {
		o := &p.Orgs[k]
		for i := range o.Connectors {
			for _, a := range o.PrivateApps {
				if a.Mode == ModeDirect && a.Connector == o.Connectors[i].Name {
					out = append(out, &o.Connectors[i])
					break
				}
			}
		}
	}
	return out
}
