package policy

// Private Access applications: services in private networks behind an app
// connector. Per app the admin chooses how they are reached:
//
//	inspect  through the gateway: HTTP(S) (80/443) by ptproxy, anything else by
//	         the gateway's firewall (anchor portti/pa), identity = device owner
//	direct   peer-to-peer device ⇄ connector; the gateway's data plane never
//	         carries it (traffic for it through the gateway is refused)
//
// A direct app that cannot be reached peer-to-peer is unreachable, visibly,
// unless the admin set relay "encrypted": then the device may fall back to
// the encrypted relay (wireguard.relay), which forwards the WireGuard packets
// without being able to read them. Never the inspecting data plane.
//
// Access: users/groups as in rules (both empty = every identified device
// owner; anonymous never). require "user" (a person authenticated) only for
// apps reached entirely over HTTP(S) in inspect mode: L4 rules see devices.

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

const (
	ModeInspect = "inspect"
	ModeDirect  = "direct"
)

type PrivateApp struct {
	Name      string   `json:"name"`
	Hosts     []string `json:"hosts,omitempty"` // names clients use (DNS, Host, SNI)
	Addrs     []string `json:"addrs"`           // IPv4 prefixes, inside the connector's routes
	Ports     []int    `json:"ports"`
	Proto     string   `json:"proto,omitempty"` // tcp (default) | udp
	Connector string   `json:"connector"`
	Mode      string   `json:"mode"`
	Users     []string `json:"users,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Require   string   `json:"require,omitempty"`
	Relay     string   `json:"relay,omitempty"` // "" (none) | "encrypted" (direct only)
}

const RelayEncrypted = "encrypted"

// L7 reports whether port of this app is handled by ptproxy (inspect, tcp 80/443).
func (a *PrivateApp) L7(port int) bool {
	return a.Mode == ModeInspect && a.Proto == "tcp" && (port == 80 || port == 443)
}

func (a *PrivateApp) Prefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(a.Addrs))
	for _, s := range a.Addrs {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func (o *Org) normalizeApps() error {
	if o.PrivateApps == nil {
		o.PrivateApps = []PrivateApp{}
	}
	seen := map[string]bool{}
	for i := range o.PrivateApps {
		a := &o.PrivateApps[i]
		if !ValidName(a.Name) || seen[a.Name] {
			return fmt.Errorf("policy: private app #%d: invalid or duplicate name %q", i+1, a.Name)
		}
		seen[a.Name] = true
		bad := func(f string, args ...any) error {
			return fmt.Errorf("policy: private app %s: %s", a.Name, fmt.Sprintf(f, args...))
		}
		c := o.Connector(a.Connector)
		if c == nil {
			return bad("unknown connector %q", a.Connector)
		}
		var routes []netip.Prefix
		for _, r := range c.Routes {
			routes = append(routes, netip.MustParsePrefix(r))
		}
		if len(a.Addrs) == 0 {
			return bad("addrs must not be empty")
		}
		for j, s := range a.Addrs {
			if !strings.Contains(s, "/") {
				s += "/32"
			}
			pr, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil || !pr.Addr().Is4() {
				return bad("addr %q: want an IPv4 address or prefix", a.Addrs[j])
			}
			pr = pr.Masked()
			inside := false
			for _, r := range routes {
				if r.Bits() <= pr.Bits() && r.Contains(pr.Addr()) {
					inside = true
				}
			}
			if !inside {
				return bad("addr %s is not behind connector %s (%v)", pr, c.Name, c.Routes)
			}
			a.Addrs[j] = pr.String()
		}
		for j, h := range a.Hosts {
			n := NormalizeHost(h)
			if n == "" || strings.Contains(n, "*") {
				return bad("host %q: exact names only", h)
			}
			a.Hosts[j] = n
		}
		if len(a.Hosts) > 0 && (len(a.Addrs) != 1 || !strings.HasSuffix(a.Addrs[0], "/32")) {
			// a name must stand for exactly one address (the gateway dials it without DNS)
			return bad("hosts need exactly one /32 addr")
		}
		if a.Proto == "" {
			a.Proto = "tcp"
		}
		if a.Proto != "tcp" && a.Proto != "udp" {
			return bad("proto must be tcp or udp")
		}
		if len(a.Ports) == 0 {
			return bad("ports must not be empty")
		}
		for _, pt := range a.Ports {
			if pt < 1 || pt > 65535 {
				return bad("port %d out of range", pt)
			}
		}
		switch a.Mode {
		case ModeInspect, ModeDirect:
		default:
			return bad("mode must be %q or %q", ModeInspect, ModeDirect)
		}
		if err := checkNames(a.Users); err != nil {
			return bad("users: %v", err)
		}
		if err := checkNames(a.Groups); err != nil {
			return bad("groups: %v", err)
		}
		switch a.Require {
		case "":
		case LevelUser:
			for _, pt := range a.Ports {
				if !a.L7(pt) {
					return bad("require %q needs every port reached over HTTP(S) in inspect mode (port %d is not)", LevelUser, pt)
				}
			}
		default:
			return bad("require must be %q", LevelUser)
		}
	}
	// A device has one WireGuard peer per connector: on the relay it carries
	// every direct app of that connector, so they must all allow it.
	relayOf := map[string]string{}
	for i := range o.PrivateApps {
		a := &o.PrivateApps[i]
		switch a.Relay {
		case "":
		case RelayEncrypted:
			if a.Mode != ModeDirect {
				return fmt.Errorf("policy: private app %s: relay is for direct apps (inspect apps go through the gateway anyway)", a.Name)
			}
			if o.p.WireGuard.Relay == "" {
				return fmt.Errorf("policy: private app %s: relay %q needs wireguard.relay", a.Name, a.Relay)
			}
		default:
			return fmt.Errorf("policy: private app %s: relay must be %q or empty", a.Name, RelayEncrypted)
		}
		if a.Mode != ModeDirect {
			continue
		}
		if prev, ok := relayOf[a.Connector]; ok && prev != a.Relay {
			return fmt.Errorf("policy: private app %s: direct apps of connector %s must agree on relay (one peer carries them all)", a.Name, a.Connector)
		}
		relayOf[a.Connector] = a.Relay
	}
	// WireGuard picks peers by address, not port: an address reached directly
	// would pull inspect traffic for it into the peer-to-peer path too.
	for i := range o.PrivateApps {
		for j := range o.PrivateApps {
			a, b := &o.PrivateApps[i], &o.PrivateApps[j]
			if a.Mode != ModeDirect || b.Mode != ModeInspect {
				continue
			}
			for _, x := range a.Prefixes() {
				for _, y := range b.Prefixes() {
					if x.Overlaps(y) {
						return fmt.Errorf("policy: private app %s (direct) and %s (inspect) share addresses %s/%s: an address is either inspected or direct", a.Name, b.Name, x, y)
					}
				}
			}
		}
	}
	return nil
}

// Serves: proto/port at the app's address is this app.
func (a *PrivateApp) Serves(proto string, port int) bool {
	return a.Proto == proto && slices.Contains(a.Ports, port)
}

// AppsAt: the apps at host (a name or an IPv4 literal), in policy order.
func (o *Org) AppsAt(host string) []*PrivateApp {
	h := NormalizeHost(host)
	ip, ipErr := netip.ParseAddr(h)
	var out []*PrivateApp
	for i := range o.PrivateApps {
		a := &o.PrivateApps[i]
		at := slices.Contains(a.Hosts, h)
		if !at && ipErr == nil {
			at = slices.ContainsFunc(a.Prefixes(), func(pr netip.Prefix) bool { return pr.Contains(ip) })
		}
		if at {
			out = append(out, a)
		}
	}
	return out
}

// AppAllows decides access to app a for proto/port and user u (nil =
// anonymous): action and the rule name to log. Mirrors ptproxy's PrivateApp::decide.
func (o *Org) AppAllows(a *PrivateApp, proto string, port int, u *User) (Action, string) {
	switch {
	case a.Mode == ModeDirect:
		return Block, "app:" + a.Name + ":direct-only"
	case !a.Serves(proto, port):
		return Block, "app:" + a.Name + ":port"
	case u == nil:
		return Block, "app:" + a.Name + ":anonymous"
	case !IdentityMatch(a.Users, a.Groups, u):
		return Block, "app:" + a.Name
	}
	return Allow, "app:" + a.Name
}

// EvaluateApp mirrors ptproxy's Policy::evaluate_app: a connection to a
// private app is decided by the app; any other private address is refused
// (private:not-an-app); ok=false: not private, the general rules decide.
// o nil = traffic of no org (reaches no app).
func EvaluateApp(o *Org, host, proto string, port int, u *User) (a Action, rule string, ok bool) {
	if o != nil {
		// as ptproxy: of the apps serving proto/port at host, one that allows
		// decides, else the first of them; none serving it: the first app at host
		apps := o.AppsAt(host)
		found := false
		for _, app := range apps {
			if !app.Serves(proto, port) {
				continue
			}
			act, r := o.AppAllows(app, proto, port, u)
			if act == Allow {
				return act, r, true
			}
			if !found {
				a, rule, found = act, r, true
			}
		}
		if found {
			return a, rule, true
		}
		if len(apps) > 0 {
			a, rule = o.AppAllows(apps[0], proto, port, u)
			return a, rule, true
		}
	}
	if ip, err := netip.ParseAddr(NormalizeHost(host)); err == nil && !IsPublic(ip) {
		return Block, "private:not-an-app", true
	}
	return "", "", false
}

// IsPublic mirrors ptproxy's broker::is_public (what the gateway may dial on
// the internet side).
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		doc := netip.MustParsePrefix
		return !(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() ||
			b == [4]byte{255, 255, 255, 255} || b[0] == 0 || b[0] >= 240 || (b[0] == 100 && b[1]&0xc0 == 64) ||
			doc("192.0.2.0/24").Contains(ip) || doc("198.51.100.0/24").Contains(ip) || doc("203.0.113.0/24").Contains(ip))
	}
	return !(ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

var errNoApp = errors.New("no such private app")

// App by name.
func (o *Org) App(name string) (*PrivateApp, error) {
	for i := range o.PrivateApps {
		if o.PrivateApps[i].Name == name {
			return &o.PrivateApps[i], nil
		}
	}
	return nil, errNoApp
}
