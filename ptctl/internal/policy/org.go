package policy

// Orgs (tenants). See the package comment: everything a tenant owns lives in
// its Org, names are unique within the org, IDs across the whole policy, and
// orgs themselves are referred to by ID only.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

var (
	ifnameRe = regexp.MustCompile(`^pt[0-9]{1,4}$`)
	// login domains: lower-case DNS names (no wildcard), at least one dot.
	domainRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
)

// Site kinds: how a site's traffic arrives. A site is matched by its
// source prefixes whatever the kind; the kind says what the path is.
//   - ip, gre, ipsec: on a network or a tunnel the operator set up (the
//     frame's: a prefix there could capture another org's traffic);
//   - wg: a WireGuard site-to-site link on the org's own tunnel, made by
//     the platform when the org asks (the org's contents): wg(4) takes the
//     prefixes only from that peer's key, so they can be nobody else's.
const (
	SiteIP    = "ip"
	SiteGRE   = "gre"
	SiteIPsec = "ipsec"
	SiteWG    = "wg"
)

// Site is a network of an org reached over a fixed path: traffic from
// Sources is the org's. A site tells the org only, never a user (addresses
// are shared behind its router). A wg site is a peer of the org's tunnel:
// its router's tunnel address IP and its key WgKey (the router's own
// traffic is the site's too).
type Site struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Sources []string `json:"sources"`
	IP      string   `json:"ip,omitempty"`
	WgKey   string   `json:"wg_key,omitempty"`
}

// Contains: an address of the site (its sources, its router's tunnel address).
func (s *Site) Contains(a netip.Addr) bool {
	if s.IP != "" && s.IP == a.String() {
		return true
	}
	for _, src := range s.Sources {
		if p, err := netip.ParsePrefix(src); err == nil && p.Contains(a) {
			return true
		}
	}
	return false
}

// Admins selects the org's administrators (users of the org named here or
// in one of these groups). Both empty = nobody but the global admin.
type Admins struct {
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

type Org struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	LoginDomain string       `json:"login_domain,omitempty"`
	FIB         int          `json:"fib"`
	WireGuard   OrgWireGuard `json:"wireguard"`
	Admins      Admins       `json:"admins"`
	Groups      []Group      `json:"groups"`
	Users       []User       `json:"users"`
	Devices     []Device     `json:"devices"`
	Sites       []Site       `json:"sites"`
	Connectors  []Connector  `json:"connectors"`
	PrivateApps []PrivateApp `json:"private_apps"`
	Ruleset

	p *Policy // set by Normalize
}

// Policy is the policy this org belongs to (valid after Normalize).
func (o *Org) Policy() *Policy { return o.p }

func randomID(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

// UnknownLogin is what goes to ptauth for a login name that resolves to
// nobody (ptctl's console login, ptproxy's portal and proxy credentials): never
// what was typed, which could be another org's user id. No user has it.
// Same value as auth.UnknownLogin (ptauth throttles it by what was typed).
const UnknownLogin = "unknown"

// NewUserID, NewGroupID, NewOrgID return fresh IDs (a letter + 12 hex digits).
func NewUserID() string  { return randomID("u") }
func NewGroupID() string { return randomID("g") }
func NewOrgID() string   { return randomID("o") }

// FIBs above this are refused (the gateway needs net.fibs > fib).
const MaxFIB = 63

type globalSeen struct {
	orgID, domain, ifname, groupID, userID, ip, key map[string]bool
	port                                            map[int]bool
}

func newGlobalSeen() *globalSeen {
	m := func() map[string]bool { return map[string]bool{} }
	return &globalSeen{orgID: m(), domain: m(), ifname: m(), groupID: m(), userID: m(), ip: m(), key: m(), port: map[int]bool{}}
}

func validDisplayName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

func (o *Org) normalize(g *globalSeen) error {
	if !ValidID(o.ID) {
		return fmt.Errorf("policy: invalid id %q", o.ID)
	}
	if g.orgID[o.ID] {
		return errors.New("policy: duplicate id")
	}
	g.orgID[o.ID] = true
	o.Name = strings.TrimSpace(o.Name)
	if !validDisplayName(o.Name) {
		return fmt.Errorf("policy: name %q: 1..64 characters, no control characters", o.Name)
	}
	if o.LoginDomain != "" {
		d := NormalizeHost(o.LoginDomain)
		if !domainRe.MatchString(d) || len(d) > 253 {
			return fmt.Errorf("policy: login_domain %q: want a DNS name", o.LoginDomain)
		}
		if g.domain[d] {
			return fmt.Errorf("policy: login_domain %q is used by another org", d)
		}
		g.domain[d] = true
		o.LoginDomain = d
	}
	if o.FIB < 0 || o.FIB > MaxFIB {
		return fmt.Errorf("policy: fib %d: want 0..%d", o.FIB, MaxFIB)
	}
	if err := o.WireGuard.normalize(o.p, g); err != nil {
		return err
	}
	for _, l := range []*[]Group{&o.Groups} {
		if *l == nil {
			*l = []Group{}
		}
	}
	if o.Users == nil {
		o.Users = []User{}
	}
	if o.Devices == nil {
		o.Devices = []Device{}
	}
	if o.Sites == nil {
		o.Sites = []Site{}
	}
	groups := map[string]bool{}
	for i := range o.Groups {
		gr := &o.Groups[i]
		if !ValidName(gr.Name) {
			return fmt.Errorf("policy: group #%d: invalid name %q", i+1, gr.Name)
		}
		if groups[gr.Name] {
			return fmt.Errorf("policy: group %q: duplicate", gr.Name)
		}
		groups[gr.Name] = true
		if !ValidID(gr.ID) {
			return fmt.Errorf("policy: group %q: invalid id %q", gr.Name, gr.ID)
		}
		if g.groupID[gr.ID] {
			return fmt.Errorf("policy: group %q: duplicate id %q", gr.Name, gr.ID)
		}
		g.groupID[gr.ID] = true
		gr.Description = strings.TrimSpace(gr.Description)
		if len(gr.Description) > 256 {
			return fmt.Errorf("policy: group %q: description too long", gr.Name)
		}
	}
	users := map[string]bool{}
	for i := range o.Users {
		u := &o.Users[i]
		if !ValidName(u.Name) {
			return fmt.Errorf("policy: user #%d: invalid name %q", i+1, u.Name)
		}
		if users[u.Name] {
			return fmt.Errorf("policy: user %q: duplicate", u.Name)
		}
		users[u.Name] = true
		if !ValidID(u.ID) || u.ID == UnknownLogin {
			return fmt.Errorf("policy: user %q: invalid id %q", u.Name, u.ID)
		}
		if g.userID[u.ID] {
			return fmt.Errorf("policy: user %q: duplicate id %q", u.Name, u.ID)
		}
		g.userID[u.ID] = true
		if u.Groups == nil {
			u.Groups = []string{}
		}
		in := map[string]bool{}
		for _, gn := range u.Groups {
			if !groups[gn] {
				return fmt.Errorf("policy: user %q: no group %q in this org", u.Name, gn)
			}
			if in[gn] {
				return fmt.Errorf("policy: user %q: group %q listed twice", u.Name, gn)
			}
			in[gn] = true
		}
	}
	wgNet := o.Prefix()
	for i := range o.Devices {
		d := &o.Devices[i]
		a, err := netip.ParseAddr(strings.TrimSpace(d.IP))
		if err != nil || !a.Is4() {
			return fmt.Errorf("policy: device #%d: ip %q must be an IPv4 address", i+1, d.IP)
		}
		d.IP = a.String()
		if g.ip[d.IP] {
			return fmt.Errorf("policy: device %s: address already used", d.IP)
		}
		g.ip[d.IP] = true
		if !users[d.User] {
			return fmt.Errorf("policy: device %s: no user %q in this org", d.IP, d.User)
		}
		if d.WgKey != "" {
			k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(d.WgKey))
			if err != nil || len(k) != 32 {
				return fmt.Errorf("policy: device %s: wg_key must be a base64 WireGuard public key", d.IP)
			}
			d.WgKey = base64.StdEncoding.EncodeToString(k)
			if g.key[d.WgKey] {
				return fmt.Errorf("policy: device %s: duplicate wg_key", d.IP)
			}
			g.key[d.WgKey] = true
		}
		inNet := wgNet.IsValid() && wgNet.Contains(a)
		switch {
		case d.WgKey != "" && !wgNet.IsValid():
			return fmt.Errorf("policy: device %s: wg_key needs the org's wireguard.net", d.IP)
		case d.WgKey != "" && (!inNet || a == wgNet.Addr() || a == o.Gateway() || !wgNet.Contains(a.Next())):
			// the address is what wg(4) binds to the key: it must be a tunnel host
			return fmt.Errorf("policy: device %s: a wg device address must be a host in %s other than the gateway", d.IP, wgNet)
		case d.WgKey == "" && inNet:
			return fmt.Errorf("policy: device %s: tunnel addresses belong to wg devices", d.IP)
		}
	}
	sites := map[string]bool{}
	for i := range o.Sites {
		s := &o.Sites[i]
		if !ValidName(s.Name) || sites[s.Name] {
			return fmt.Errorf("policy: site #%d: invalid or duplicate name %q", i+1, s.Name)
		}
		sites[s.Name] = true
		switch s.Kind {
		case SiteIP, SiteGRE, SiteIPsec:
			if s.IP != "" || s.WgKey != "" {
				return fmt.Errorf("policy: site %s: ip and wg_key are for kind %q", s.Name, SiteWG)
			}
		case SiteWG:
		default:
			return fmt.Errorf("policy: site %s: kind must be %q, %q, %q or %q", s.Name, SiteIP, SiteGRE, SiteIPsec, SiteWG)
		}
		if len(s.Sources) == 0 {
			return fmt.Errorf("policy: site %s: sources must not be empty", s.Name)
		}
		for j, src := range s.Sources {
			if !strings.Contains(src, "/") {
				src += "/32"
			}
			pr, err := netip.ParsePrefix(strings.TrimSpace(src))
			if err != nil || !pr.Addr().Is4() {
				return fmt.Errorf("policy: site %s: source %q: want an IPv4 address or prefix", s.Name, s.Sources[j])
			}
			s.Sources[j] = pr.Masked().String()
		}
	}
	if err := o.normalizeConnectors(g); err != nil {
		return err
	}
	// wg sites after the connectors: their prefixes are checked against the routes
	for i := range o.Sites {
		if o.Sites[i].Kind == SiteWG {
			if err := o.normalizeWgSite(&o.Sites[i], g); err != nil {
				return err
			}
		}
	}
	if err := o.normalizeApps(); err != nil {
		return err
	}
	if err := o.Ruleset.normalize(false, o.p.SiteAliases); err != nil {
		return err
	}
	return o.checkRefs(users, groups)
}

// normalizeWgSite: a site-to-site peer of the org's tunnel: its router's
// address a host of the tunnel net, its key a WireGuard key, both unused
// elsewhere; its prefixes outside the tunnel pool (later orgs' tunnels are
// cut from it) and the gateway's own NATed inside network.
func (o *Org) normalizeWgSite(s *Site, g *globalSeen) error {
	wgNet := o.Prefix()
	if !wgNet.IsValid() {
		return fmt.Errorf("policy: site %s: a wg site needs the org's wireguard.net", s.Name)
	}
	a, err := netip.ParseAddr(strings.TrimSpace(s.IP))
	if err != nil || !wgNet.Contains(a) || a == wgNet.Addr() || a == o.Gateway() || !wgNet.Contains(a.Next()) {
		return fmt.Errorf("policy: site %s: ip %q must be a host in %s other than the gateway", s.Name, s.IP, wgNet)
	}
	s.IP = a.String()
	if g.ip[s.IP] {
		return fmt.Errorf("policy: site %s: ip %s already used", s.Name, s.IP)
	}
	g.ip[s.IP] = true
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.WgKey))
	if err != nil || len(k) != 32 {
		return fmt.Errorf("policy: site %s: wg_key must be a base64 WireGuard public key", s.Name)
	}
	s.WgKey = base64.StdEncoding.EncodeToString(k)
	if g.key[s.WgKey] {
		return fmt.Errorf("policy: site %s: duplicate wg_key", s.Name)
	}
	g.key[s.WgKey] = true
	pool := o.p.WireGuard.PoolPrefix()
	inside, _ := netip.ParsePrefix(o.p.WireGuard.NatInside)
	for _, src := range s.Sources {
		pr := netip.MustParsePrefix(src)
		switch {
		case pr.Overlaps(wgNet):
			return fmt.Errorf("policy: site %s: source %s overlaps the tunnel net", s.Name, pr)
		case pool.IsValid() && pr.Overlaps(pool):
			return fmt.Errorf("policy: site %s: source %s overlaps wireguard.pool %s (where org tunnels are made)", s.Name, pr, pool)
		case inside.IsValid() && pr.Overlaps(inside):
			return fmt.Errorf("policy: site %s: source %s overlaps the gateway's inside network %s", s.Name, pr, inside)
		case pr.Bits() < 8:
			return fmt.Errorf("policy: site %s: source %s: want /8 or longer", s.Name, pr)
		}
		for _, c := range o.Connectors {
			for _, r := range c.Routes {
				if pr.Overlaps(netip.MustParsePrefix(r)) {
					return fmt.Errorf("policy: site %s: source %s overlaps connector %s's route %s", s.Name, pr, c.Name, r)
				}
			}
		}
	}
	return nil
}

// WgSite finds a wg site by its key (nil if none).
func (p *Policy) WgSite(key string) (*Org, *Site) {
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for j := range o.Sites {
			if o.Sites[j].Kind == SiteWG && o.Sites[j].WgKey == key {
				return o, &o.Sites[j]
			}
		}
	}
	return nil, nil
}

// checkRefs: every user or group named by the org's rules, apps and admins
// exists in the org (a name that matches nobody is a typo or a stale rule;
// rules naming a deleted user must be edited first).
func (o *Org) checkRefs(users, groups map[string]bool) error {
	var err error
	o.eachRef(func(where string, us, gs []string) {
		for _, n := range us {
			if !users[n] && err == nil {
				err = fmt.Errorf("policy: %s: no user %q in this org", where, n)
			}
		}
		for _, n := range gs {
			if !groups[n] && err == nil {
				err = fmt.Errorf("policy: %s: no group %q in this org", where, n)
			}
		}
	})
	return err
}

// eachRef calls fn with every users/groups selector of the org.
func (o *Org) eachRef(fn func(where string, users, groups []string)) {
	for _, r := range o.Rules {
		fn("rule "+r.Name, r.Users, r.Groups)
	}
	for _, r := range o.ResponseRules {
		fn("response rule "+r.Name, r.Users, r.Groups)
	}
	for _, r := range o.DlpRules {
		fn("dlp rule "+r.Name, r.Users, r.Groups)
	}
	for _, r := range o.Firewall.Rules {
		fn("firewall rule "+r.Name, r.Users, r.Groups)
	}
	for _, a := range o.PrivateApps {
		fn("private app "+a.Name, a.Users, a.Groups)
	}
	fn("admins", o.Admins.Users, o.Admins.Groups)
}

// UserRefs / GroupRefs list what names a user / group (rules, apps, admins).
func (o *Org) UserRefs(name string) []string {
	var out []string
	o.eachRef(func(where string, us, _ []string) {
		if slices.Contains(us, name) {
			out = append(out, where)
		}
	})
	return out
}

func (o *Org) GroupRefs(name string) []string {
	var out []string
	o.eachRef(func(where string, _, gs []string) {
		if slices.Contains(gs, name) {
			out = append(out, where)
		}
	})
	return out
}

// checkAcrossOrgs: what orgs must not share. Tunnel nets and site sources
// identify the org traffic comes from, so they never overlap anywhere.
// Orgs in the same FIB share one routing table: their connector routes must
// not overlap either (orgs in different FIBs may use the same private nets).
func (p *Policy) checkAcrossOrgs() error {
	type pfx struct {
		org, what string
		p         netip.Prefix
	}
	var ident []pfx
	for i := range p.Orgs {
		o := &p.Orgs[i]
		if n := o.Prefix(); n.IsValid() {
			ident = append(ident, pfx{o.ID, "tunnel net", n})
		}
		for _, s := range o.Sites {
			for _, src := range s.Sources {
				ident = append(ident, pfx{o.ID, "site " + s.Name, netip.MustParsePrefix(src)})
			}
		}
	}
	for i := range ident {
		for j := i + 1; j < len(ident); j++ {
			a, b := ident[i], ident[j]
			if a.p.Overlaps(b.p) {
				return fmt.Errorf("policy: org %s %s %s overlaps org %s %s %s", a.org, a.what, a.p, b.org, b.what, b.p)
			}
		}
	}
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for _, d := range o.Devices {
			a := netip.MustParseAddr(d.IP)
			for _, x := range ident {
				if x.what == "tunnel net" && x.org != o.ID && x.p.Contains(a) {
					return fmt.Errorf("policy: org %s: device %s is inside org %s's tunnel net", o.ID, d.IP, x.org)
				}
			}
		}
	}
	var routes []pfx
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for _, c := range o.Connectors {
			for _, r := range c.Routes {
				routes = append(routes, pfx{o.ID, fmt.Sprintf("%d", o.FIB), netip.MustParsePrefix(r)})
			}
		}
	}
	for i := range routes {
		for j := i + 1; j < len(routes); j++ {
			a, b := routes[i], routes[j]
			if a.org != b.org && a.what == b.what && a.p.Overlaps(b.p) {
				return fmt.Errorf("policy: orgs %s and %s share fib %s and their connector routes %s, %s overlap (give one its own fib)", a.org, b.org, a.what, a.p, b.p)
			}
		}
	}
	for _, x := range routes {
		for _, y := range ident {
			if x.p.Overlaps(y.p) {
				return fmt.Errorf("policy: org %s connector route %s overlaps org %s %s %s", x.org, x.p, y.org, y.what, y.p)
			}
		}
	}
	return nil
}

// ---- lookups ----

func (p *Policy) OrgByID(id string) *Org {
	for i := range p.Orgs {
		if p.Orgs[i].ID == id {
			return &p.Orgs[i]
		}
	}
	return nil
}

// OrgByLoginDomain finds the org a person names by its login domain.
func (p *Policy) OrgByLoginDomain(d string) *Org {
	d = NormalizeHost(d)
	if d == "" {
		return nil
	}
	for i := range p.Orgs {
		if p.Orgs[i].LoginDomain == d {
			return &p.Orgs[i]
		}
	}
	return nil
}

// UserByID finds a user (and its org) by the stable id, across orgs.
func (p *Policy) UserByID(id string) (*Org, *User) {
	for i := range p.Orgs {
		if u := p.Orgs[i].UserByID(id); u != nil {
			return &p.Orgs[i], u
		}
	}
	return nil, nil
}

// SplitLogin parses what a person typed as a login name: "alice" or
// "alice@<login domain>".
func SplitLogin(s string) (name, domain string) {
	name, domain, _ = strings.Cut(strings.TrimSpace(s), "@")
	return name, NormalizeHost(domain)
}

// ResolveLogin finds the user a login name means. known is the org the
// connection is already tied to (nil if none): there the bare name is
// enough, and a login domain naming another org is refused (nil).
func (p *Policy) ResolveLogin(login string, known *Org) (*Org, *User) {
	name, domain := SplitLogin(login)
	o := known
	if domain != "" {
		d := p.OrgByLoginDomain(domain)
		if d == nil || (known != nil && d != known) {
			return nil, nil
		}
		o = d
	}
	if o == nil {
		return nil, nil
	}
	if u := o.User(name); u != nil {
		return o, u
	}
	return nil, nil
}

func (o *Org) User(name string) *User {
	for i := range o.Users {
		if o.Users[i].Name == name {
			return &o.Users[i]
		}
	}
	return nil
}

func (o *Org) UserByID(id string) *User {
	for i := range o.Users {
		if o.Users[i].ID == id {
			return &o.Users[i]
		}
	}
	return nil
}

func (o *Org) Group(name string) *Group {
	for i := range o.Groups {
		if o.Groups[i].Name == name {
			return &o.Groups[i]
		}
	}
	return nil
}

func (o *Org) GroupByID(id string) *Group {
	for i := range o.Groups {
		if o.Groups[i].ID == id {
			return &o.Groups[i]
		}
	}
	return nil
}

// Members lists the names of the group's users.
func (o *Org) Members(group string) []string {
	out := []string{}
	for _, u := range o.Users {
		if slices.Contains(u.Groups, group) {
			out = append(out, u.Name)
		}
	}
	return out
}

// Connector by name (nil if none).
func (o *Org) Connector(name string) *Connector {
	for i := range o.Connectors {
		if o.Connectors[i].Name == name {
			return &o.Connectors[i]
		}
	}
	return nil
}

// IsAdmin reports whether u (a user of this org) administers it.
func (o *Org) IsAdmin(u *User) bool {
	if u == nil || o.UserByID(u.ID) == nil {
		return false
	}
	if len(o.Admins.Users) == 0 && len(o.Admins.Groups) == 0 {
		return false
	}
	return IdentityMatch(o.Admins.Users, o.Admins.Groups, u)
}

// Scope is the ruleset that decides traffic of org o (nil = no org).
func (p *Policy) Scope(o *Org) *Ruleset {
	if o == nil {
		return &p.Ruleset
	}
	return &o.Ruleset
}

// Effective reports whether a device may attribute traffic to its user.
func (p *Policy) Effective(d *Device) bool { return d.WgKey != "" || p.Identity.IPBound }

// Origin is what the source address of a connection says about it.
type Origin struct {
	Org       *Org       // nil = tied to no org (top-level ruleset)
	Device    *Device    // a device whose address this is (and may carry its user)
	Connector *Connector // an app connector's tunnel address (never an identity)
	Site      *Site      // the org's site the address is in
	// Channel is what a user session from there is bound to; "" = nothing
	// from there may carry a user (no session, no device).
	Channel string
}

// OriginOf mirrors ptproxy's Policy::origin_of: device first, then
// connector, then site; under ip_bound any address is a channel.
func (p *Policy) OriginOf(ip string) Origin {
	var bare string
	if p.Identity.IPBound {
		bare = "ip:" + ip
	}
	for i := range p.Orgs {
		o := &p.Orgs[i]
		for j := range o.Devices {
			d := &o.Devices[j]
			if d.IP == ip && p.Effective(d) {
				return Origin{Org: o, Device: d, Channel: d.Channel()}
			}
		}
		for j := range o.Connectors {
			if o.Connectors[j].IP == ip {
				return Origin{Org: o, Connector: &o.Connectors[j]}
			}
		}
	}
	a, err := netip.ParseAddr(ip)
	if err == nil {
		for i := range p.Orgs {
			o := &p.Orgs[i]
			for j := range o.Sites {
				if o.Sites[j].Contains(a) {
					return Origin{Org: o, Site: &o.Sites[j], Channel: bare}
				}
			}
		}
	}
	return Origin{Channel: bare}
}

// DeviceUser mirrors ptproxy's device attribution: the org and user a
// device address stands for.
func (p *Policy) DeviceUser(ip string) (*Org, *User) {
	og := p.OriginOf(ip)
	if og.Device == nil {
		return og.Org, nil
	}
	return og.Org, og.Org.User(og.Device.User)
}

// RenameUser renames a user and every reference to the old name (rules,
// response rules, firewall rules, apps, admins, devices). The ID does not
// change, so sessions and credentials carry over.
func (o *Org) RenameUser(old, name string) error {
	u := o.User(old)
	if u == nil {
		return fmt.Errorf("no such user %q", old)
	}
	if !ValidName(name) {
		return fmt.Errorf("invalid name %q", name)
	}
	if old == name {
		return nil
	}
	if o.User(name) != nil {
		return fmt.Errorf("user %q exists", name)
	}
	u.Name = name
	o.swapRefs(old, name, true)
	for i := range o.Devices {
		if o.Devices[i].User == old {
			o.Devices[i].User = name
		}
	}
	return nil
}

// RenameGroup renames a group and every reference to it (memberships,
// rules, apps, admins). The ID does not change.
func (o *Org) RenameGroup(old, name string) error {
	gr := o.Group(old)
	if gr == nil {
		return fmt.Errorf("no such group %q", old)
	}
	if !ValidName(name) {
		return fmt.Errorf("invalid name %q", name)
	}
	if old == name {
		return nil
	}
	if o.Group(name) != nil {
		return fmt.Errorf("group %q exists", name)
	}
	gr.Name = name
	o.swapRefs(old, name, false)
	for i := range o.Users {
		swap(o.Users[i].Groups, old, name)
	}
	return nil
}

// DeleteGroup removes a group and the users' memberships in it. Refused
// while rules, apps or admins name it (removing a group from a selector
// could widen it to everyone).
func (o *Org) DeleteGroup(name string) error {
	if o.Group(name) == nil {
		return fmt.Errorf("no such group %q", name)
	}
	if refs := o.GroupRefs(name); len(refs) > 0 {
		return fmt.Errorf("group %q is used by %s", name, strings.Join(refs, ", "))
	}
	for i := range o.Groups {
		if o.Groups[i].Name == name {
			o.Groups = append(o.Groups[:i], o.Groups[i+1:]...)
			break
		}
	}
	for i := range o.Users {
		u := &o.Users[i]
		out := u.Groups[:0]
		for _, g := range u.Groups {
			if g != name {
				out = append(out, g)
			}
		}
		u.Groups = out
	}
	return nil
}

// DeleteUser removes a user and its devices. Refused while rules, apps or
// admins name the user.
func (o *Org) DeleteUser(name string) (*User, error) {
	u := o.User(name)
	if u == nil {
		return nil, fmt.Errorf("no such user %q", name)
	}
	if refs := o.UserRefs(name); len(refs) > 0 {
		return nil, fmt.Errorf("user %q is used by %s", name, strings.Join(refs, ", "))
	}
	gone := *u
	for i := range o.Users {
		if o.Users[i].Name == name {
			o.Users = append(o.Users[:i], o.Users[i+1:]...)
			break
		}
	}
	devs := o.Devices[:0]
	for _, d := range o.Devices {
		if d.User != name {
			devs = append(devs, d)
		}
	}
	o.Devices = devs
	return &gone, nil
}

func swap(list []string, old, name string) {
	for i := range list {
		if list[i] == old {
			list[i] = name
		}
	}
}

func (o *Org) swapRefs(old, name string, user bool) {
	pick := func(us, gs []string) []string {
		if user {
			return us
		}
		return gs
	}
	for i := range o.Rules {
		swap(pick(o.Rules[i].Users, o.Rules[i].Groups), old, name)
	}
	for i := range o.ResponseRules {
		swap(pick(o.ResponseRules[i].Users, o.ResponseRules[i].Groups), old, name)
	}
	for i := range o.DlpRules {
		swap(pick(o.DlpRules[i].Users, o.DlpRules[i].Groups), old, name)
	}
	for i := range o.Firewall.Rules {
		swap(pick(o.Firewall.Rules[i].Users, o.Firewall.Rules[i].Groups), old, name)
	}
	for i := range o.PrivateApps {
		swap(pick(o.PrivateApps[i].Users, o.PrivateApps[i].Groups), old, name)
	}
	swap(pick(o.Admins.Users, o.Admins.Groups), old, name)
}

// normalizeConnectors validates connectors against the org's tunnel net
// and the addresses and keys used so far.
func (o *Org) normalizeConnectors(g *globalSeen) error {
	if o.Connectors == nil {
		o.Connectors = []Connector{}
	}
	wgNet := o.Prefix()
	seenName := map[string]bool{}
	routeOwner := map[netip.Prefix]string{}
	for i := range o.Connectors {
		c := &o.Connectors[i]
		if !ValidName(c.Name) || seenName[c.Name] {
			return fmt.Errorf("policy: connector #%d: invalid or duplicate name %q", i+1, c.Name)
		}
		seenName[c.Name] = true
		if !wgNet.IsValid() {
			return fmt.Errorf("policy: connector %s: needs the org's wireguard.net", c.Name)
		}
		a, err := netip.ParseAddr(strings.TrimSpace(c.IP))
		if err != nil || !wgNet.Contains(a) || a == wgNet.Addr() || a == o.Gateway() || !wgNet.Contains(a.Next()) {
			return fmt.Errorf("policy: connector %s: ip %q must be a host in %s other than the gateway", c.Name, c.IP, wgNet)
		}
		c.IP = a.String()
		if g.ip[c.IP] {
			return fmt.Errorf("policy: connector %s: ip %s already used", c.Name, c.IP)
		}
		g.ip[c.IP] = true
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(c.WgKey))
		if err != nil || len(k) != 32 {
			return fmt.Errorf("policy: connector %s: wg_key must be a base64 WireGuard public key", c.Name)
		}
		c.WgKey = base64.StdEncoding.EncodeToString(k)
		if g.key[c.WgKey] {
			return fmt.Errorf("policy: connector %s: duplicate wg_key", c.Name)
		}
		g.key[c.WgKey] = true
		if len(c.Routes) == 0 {
			return fmt.Errorf("policy: connector %s: routes must not be empty", c.Name)
		}
		for j, r := range c.Routes {
			pr, err := netip.ParsePrefix(strings.TrimSpace(r))
			if err != nil || !pr.Addr().Is4() || pr.Bits() < 8 {
				return fmt.Errorf("policy: connector %s: route %q: want an IPv4 prefix /8 or longer", c.Name, r)
			}
			pr = pr.Masked()
			if pr.Overlaps(wgNet) {
				return fmt.Errorf("policy: connector %s: route %s overlaps the tunnel net", c.Name, pr)
			}
			if owner, ok := routeOwner[pr]; ok && owner != c.Name {
				return fmt.Errorf("policy: connectors %s and %s have the same WireGuard route %s", owner, c.Name, pr)
			}
			routeOwner[pr] = c.Name
			c.Routes[j] = pr.String()
		}
	}
	return nil
}
