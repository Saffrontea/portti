// Package policy mirrors ptproxy's policy format (portti/ptproxy/src/policy.rs).
//
// Matching semantics must stay identical to the Rust side:
// first matching rule wins, else Default; patterns are "example.com" (exact),
// "*.example.com" (subdomains only) or "*" (any). Hosts are lowercased and
// trailing dots dropped. A rule with Users/Groups applies only to an
// authenticated user named there or in one of those groups. A rule with
// Paths ("/exact" or "/prefix*", query ignored) only matches when the path is
// known; Evaluate with path "" (connection level) skips such rules.
// TLSInspection: Bypass list wins, then Inspect list, then Default.
// Firewall (L3/L4, applied to pf by ptagent; ptproxy ignores it): first
// matching rule wins, else Firewall.Default (absent = block).
//
// Tenancy: a policy holds Orgs (tenants). Each org has its own directory
// (users, groups, devices, sites, connectors), Private Access apps and
// Ruleset. Traffic is tied to an org by where it comes from (a device's or
// connector's tunnel address, a site's source prefix) or by who
// authenticated (the user's id); traffic tied to none is decided by the
// top-level Ruleset, which cannot name users or groups. Orgs are referred to
// by ID only: Name is for display and need not be unique; LoginDomain is the
// one thing a person may type to name an org.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
	// User IDs: stable and never reused (token subjects, ptauth credentials,
	// future SCIM ids). ptctl assigns "u" + 12 hex digits.
	idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,63}$`)
	// RFC 7230 token: HTTP method and header-field names.
	tokenRe = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	// Content-Type pattern: "*", "*/*", "type/*" or "type/subtype".
	ctRe = regexp.MustCompile(`^(\*|\*/\*|[a-z0-9.+-]+/(\*|[a-z0-9.+-]+))$`)
	// Status matcher: "Nxx" (N in 1..5) or a 3-digit code 100..599.
	statusRe = regexp.MustCompile(`^([1-5]xx|[1-5][0-9]{2})$`)
)

type Action string

const (
	Allow Action = "allow"
	Block Action = "block"
	// Warn: a page the user may continue past (request rules only).
	Warn Action = "warn"
)

func (a Action) valid() bool { return a == Allow || a == Block }

type Rule struct {
	Name   string   `json:"name"`
	Action Action   `json:"action"`
	Hosts  []string `json:"hosts,omitempty"`
	// Categories (ids, predefined or the ruleset's custom ones): the rule
	// also matches hosts in any of them. Hosts or categories are required.
	Categories []string `json:"categories,omitempty"`
	// Except: where one matches (host or one of its site aliases, and path
	// if given) this rule does not apply and evaluation goes on.
	Except []Except `json:"except,omitempty"`
	// WarnTTL: a warn rule's continue lasts this long (s; 60..604800, default 3600).
	WarnTTL *uint64  `json:"warn_ttl,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	// Methods (upper-cased): rule matches only these HTTP methods, and only
	// where a method is visible (skipped at CONNECT/SNI).
	Methods []string `json:"methods,omitempty"`
	// RequestHeaders: lower-cased name -> value pattern (all must match).
	// Value pattern: *substr* / prefix* / *suffix / exact (ASCII
	// case-insensitive); "" or "*" = header present with any value.
	// Non-empty = only matches where request headers are visible.
	RequestHeaders map[string]string `json:"request_headers,omitempty"`
	Users          []string          `json:"users,omitempty"`
	Groups         []string          `json:"groups,omitempty"`
	// Require "user": this allow rule needs a person to be authenticated
	// (portal login, token exchange, proxy credentials); a device's identity
	// alone is not enough. Unmet = sent to log in instead. "" = device enough.
	Require string `json:"require,omitempty"`
}

// Identity levels, weakest first.
const (
	LevelDevice = "device" // a registered device (key or, if allowed, address)
	LevelUser   = "user"   // a person authenticated on this channel / connection
)

// Req is what is known about a request when a rule is evaluated; mirrors the
// Rust Req. Empty Path/Method and nil Headers mean "not visible" (connection
// level), where rules constraining them are skipped. Header keys are lower-case.
type Req struct {
	Path    string
	Method  string
	Headers map[string][]string // lower-cased name -> the values of its field lines
}

// ResponseRule mirrors ptproxy's response-phase rule (policy.rs ResponseRule):
// evaluated after the upstream response head arrives. Scope is Hosts + optional
// Paths/Users/Groups; conditions are ContentTypes, Status and MaxBytes.
type ResponseRule struct {
	Name   string   `json:"name"`
	Action Action   `json:"action"`
	Hosts  []string `json:"hosts,omitempty"`
	// Categories: the rule also applies to hosts in any of them (hosts or
	// categories are required). A missing trie: a block applies, an allow not.
	Categories   []string `json:"categories,omitempty"`
	Paths        []string `json:"paths,omitempty"`
	Users        []string `json:"users,omitempty"`
	Groups       []string `json:"groups,omitempty"`
	ContentTypes []string `json:"content_types,omitempty"`
	Status       []string `json:"status,omitempty"`
	MaxBytes     *uint64  `json:"max_bytes,omitempty"`
}

// DlpAction: allow (exempts from the rules after it), monitor, block.
type DlpAction string

const (
	DlpAllow   DlpAction = "allow"
	DlpMonitor DlpAction = "monitor"
	DlpBlock   DlpAction = "block"
)

// DlpDetectors are the built-in detectors ptproxy knows (ptproxy-mw-dlp).
var DlpDetectors = []string{"credit_card", "my_number", "secrets"}

// DlpPattern is a rule's own regex; MaxLen is the longest match ptproxy holds
// back for (default 256, at most 4096).
type DlpPattern struct {
	Name   string `json:"name"`
	Regex  string `json:"regex"`
	MaxLen *int   `json:"max_len,omitempty"`
}

// DlpRule scans request bodies (ptproxy dlp.rs). Mirrors Rust DlpRule.
type DlpRule struct {
	Name   string    `json:"name"`
	Action DlpAction `json:"action"`
	Hosts  []string  `json:"hosts,omitempty"`
	// Categories: the rule also applies to hosts in any of them (hosts or
	// categories are required). A missing trie: block/monitor apply, allow not.
	Categories []string     `json:"categories,omitempty"`
	Paths      []string     `json:"paths,omitempty"`
	Methods    []string     `json:"methods,omitempty"`
	Users      []string     `json:"users,omitempty"`
	Groups     []string     `json:"groups,omitempty"`
	Detectors  []string     `json:"detectors,omitempty"`
	Patterns   []DlpPattern `json:"patterns,omitempty"`
	Keywords   []string     `json:"keywords,omitempty"`
	MinMatches *uint64      `json:"min_matches,omitempty"`
}

// Resp is what is known about a response; ContentLength < 0 means unknown.
type Resp struct {
	Status        int
	ContentType   string
	ContentLength int64
}

// RespAction mirrors the Rust RespAction.
type RespActionKind int

const (
	RespPass RespActionKind = iota
	RespBlock
	RespCap
)

type RespAction struct {
	Kind  RespActionKind
	Rule  string
	Limit uint64
}

type TLSMode string

const (
	TLSBypass  TLSMode = "bypass"
	TLSInspect TLSMode = "inspect"
)

type TLSInspection struct {
	Default TLSMode  `json:"default"`
	Inspect []string `json:"inspect"`
	Bypass  []string `json:"bypass"`
	// By category, after the host lists: bypass first, then inspect.
	InspectCategories []string `json:"inspect_categories,omitempty"`
	BypassCategories  []string `json:"bypass_categories,omitempty"`
}

// User is a directory entry of an org. ID is the stable identity (what tokens
// name as `sub` and ptauth keys credentials by; unique across orgs); Name is
// what rules and devices of the same org use, and may change. Groups are
// names of the org's groups. Credentials live in ptauth, not here.
type User struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Groups []string `json:"groups"`
}

// Group is a set of users of an org (membership is on the users). Flat: a
// group never contains groups. ID is stable (SCIM), Name is what rules use.
type Group struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Device attributes connections from IP to User when no credentials are
// presented. With WgKey the IP is the device's WireGuard tunnel address, which
// the gateway's wg(4) binds to that key, so the attribution is cryptographic
// (channel "wg:<key>"). Without it the device is a bare IP (channel "ip:<ip>"),
// honoured only when Identity.IPBound allows it.
type Device struct {
	IP    string `json:"ip"`
	User  string `json:"user"`
	WgKey string `json:"wg_key,omitempty"`
}

// Channel is what a session on this device is bound to.
func (d *Device) Channel() string {
	if d.WgKey != "" {
		return "wg:" + d.WgKey
	}
	return "ip:" + d.IP
}

// WireGuard is the gateway's shared tunnel infrastructure. Each org has its
// own tunnel (OrgWireGuard: interface, net, port); devices reach it at
// EndpointHost:<org port>, connectors at ConnectorHost:<org port>.
type WireGuard struct {
	// Pool is where ptctl allocates org tunnel nets from (a /24 each).
	Pool         string `json:"pool,omitempty"`
	EndpointHost string `json:"endpoint_host,omitempty"` // e.g. "10.1.0.1"
	// ConnectorHost is where app connectors (outside corp) reach the
	// gateway; default EndpointHost.
	ConnectorHost string `json:"connector_host,omitempty"`
	// The gateway's NAT, for peer-to-peer: a device seen at an address in
	// NatInside is reachable from outside at NatPublic with the same UDP port
	// (the gateway NATs that traffic with static-port).
	NatInside string `json:"nat_inside,omitempty"`
	NatPublic string `json:"nat_public,omitempty"`
	// Relay is the encrypted relay for direct apps that allow one
	// ("ip:first port"): it forwards WireGuard packets between a device and a
	// connector without the keys to read them. Each device ⇄ connector pair
	// (of any org) gets two consecutive ports from the first one up.
	Relay string `json:"relay,omitempty"`
}

// OrgWireGuard is an org's own tunnel on the gateway: interface Ifname (in
// the org's FIB), tunnel net Net (the gateway is its first host), UDP port
// Port. Empty Net = the org has no tunnel.
type OrgWireGuard struct {
	Ifname string `json:"ifname,omitempty"` // "pt<n>"
	Net    string `json:"net,omitempty"`    // e.g. "10.2.1.0/24"
	Port   int    `json:"port,omitempty"`
	DNS    string `json:"dns,omitempty"` // resolver handed to the org's devices
}

// Connector is a Private Access app connector: a WireGuard peer of the
// gateway that only ever connects outward (no listening ports at its site)
// and serves the private networks in Routes. Its tunnel address is IP.
type Connector struct {
	Name   string   `json:"name"`
	IP     string   `json:"ip"`
	WgKey  string   `json:"wg_key"`
	Routes []string `json:"routes"`
}

// Identity says what may carry a user's identity.
type Identity struct {
	// IPBound lets bare source addresses carry users (IP-only devices and
	// portal sessions keyed by IP). Spoofable and shared behind NAT: legacy.
	IPBound bool `json:"ip_bound"`
}

// FwRule is an L3/L4 rule for forwarded (non-web) corp traffic.
// Dst entries: "any", an IPv4 address or CIDR, or a host name (resolved by
// pfctl when the anchor is loaded). Users/Groups map to source IPs via Devices.
type FwRule struct {
	Name   string   `json:"name"`
	Action Action   `json:"action"`
	Proto  string   `json:"proto"` // tcp | udp | icmp | any
	Dst    []string `json:"dst"`
	Ports  []int    `json:"ports,omitempty"`
	Users  []string `json:"users,omitempty"`
	Groups []string `json:"groups,omitempty"`
}

type Firewall struct {
	Default Action   `json:"default"`
	Rules   []FwRule `json:"rules"`
}

// Ruleset is what decides traffic: an org's, or the top-level one for
// traffic tied to no org (which may not name users or groups).
type Ruleset struct {
	Default       Action         `json:"default"`
	TLSInspection TLSInspection  `json:"tls_inspection"`
	Firewall      Firewall       `json:"firewall"`
	Rules         []Rule         `json:"rules"`
	ResponseRules []ResponseRule `json:"response_rules"`
	DlpRules      []DlpRule      `json:"dlp_rules"`
	// URL categories (categories.go).
	CustomCategories []CustomCategory `json:"custom_categories,omitempty"`
	Recategorize     []Recategorize   `json:"recategorize,omitempty"`
	// SiteAliases: groups of domains that are one site. Top level: for
	// every ruleset; an org's: added for it.
	SiteAliases [][]string `json:"site_aliases,omitempty"`
}

type Policy struct {
	Version uint64 `json:"version"`
	// RequireAuth: traffic of no org (no device, site, session or
	// credentials) must authenticate. True unless the policy says false,
	// which lets the top-level ruleset decide anonymous traffic (a guest
	// network): an explicit choice, never what an omission means.
	RequireAuth bool      `json:"require_auth"`
	Identity    Identity  `json:"identity"`
	WireGuard   WireGuard `json:"wireguard"`
	Ruleset
	Orgs []Org `json:"orgs"`
}

func ValidID(s string) bool { return idRe.MatchString(s) }

func ValidName(s string) bool { return nameRe.MatchString(s) }

// Parse decodes strictly (unknown keys are errors: they are usually typos)
// and normalizes/validates the result.
func Parse(b []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	p := Policy{RequireAuth: true} // kept when the document omits it
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("policy: trailing data after JSON object")
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) Normalize() error {
	if err := p.WireGuard.normalize(); err != nil {
		return err
	}
	if err := p.Ruleset.normalize(true, nil); err != nil {
		return err
	}
	if p.Orgs == nil {
		p.Orgs = []Org{}
	}
	g := newGlobalSeen()
	for i := range p.Orgs {
		o := &p.Orgs[i]
		o.p = p
		if err := o.normalize(g); err != nil {
			id := o.ID
			if id == "" {
				id = fmt.Sprintf("#%d", i+1)
			}
			return fmt.Errorf("policy: org %s: %s", id, strings.TrimPrefix(err.Error(), "policy: "))
		}
	}
	if err := p.checkAcrossOrgs(); err != nil {
		return err
	}
	if len(p.relayCandidates()) > MaxRelayPairs {
		return fmt.Errorf("policy: relay supports at most %d device/connector pairs", MaxRelayPairs)
	}
	return nil
}

// normalize validates a ruleset. anon: the top-level ruleset, for traffic
// tied to no org, where naming users or groups (or requiring one) is
// meaningless. global: the top level's site aliases (nil for the top level).
func (rs *Ruleset) normalize(anon bool, global [][]string) error {
	if rs.Default == "" && anon {
		return fmt.Errorf("policy: default must be %q or %q", Allow, Block)
	}
	if rs.Default == "" {
		rs.Default = Block
	}
	if !rs.Default.valid() {
		return fmt.Errorf("policy: default must be %q or %q", Allow, Block)
	}
	if rs.Rules == nil {
		rs.Rules = []Rule{}
	}
	t := &rs.TLSInspection
	if t.Default == "" {
		t.Default = TLSBypass
	}
	if t.Default != TLSBypass && t.Default != TLSInspect {
		return fmt.Errorf("policy: tls_inspection.default must be %q or %q", TLSBypass, TLSInspect)
	}
	for _, list := range []*[]string{&t.Inspect, &t.Bypass} {
		if *list == nil {
			*list = []string{}
		}
		for i, h := range *list {
			n := NormalizeHost(h)
			if err := validPattern(n); err != nil {
				return fmt.Errorf("policy: tls_inspection host %q: %w", h, err)
			}
			(*list)[i] = n
		}
	}
	if err := rs.Firewall.normalize(); err != nil {
		return err
	}
	for _, r := range rs.Firewall.Rules {
		if anon && (len(r.Users) > 0 || len(r.Groups) > 0) {
			return fmt.Errorf("policy: firewall rule %q: users and groups belong to org rules", r.Name)
		}
	}
	seen := map[string]bool{}
	for i := range rs.Rules {
		r := &rs.Rules[i]
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" {
			return fmt.Errorf("policy: rule #%d: name is required", i+1)
		}
		if r.Name == "default" {
			return fmt.Errorf("policy: rule #%d: name %q is reserved", i+1, r.Name)
		}
		if seen[r.Name] {
			return fmt.Errorf("policy: rule %q: duplicate name", r.Name)
		}
		seen[r.Name] = true
		if !r.Action.valid() && r.Action != Warn {
			return fmt.Errorf("policy: rule %q: action must be %q, %q or %q", r.Name, Allow, Block, Warn)
		}
		switch {
		case r.Require == "":
		case r.Require != LevelUser:
			return fmt.Errorf("policy: rule %q: require must be %q", r.Name, LevelUser)
		case r.Action != Allow:
			return fmt.Errorf("policy: rule %q: require only makes sense on an allow rule", r.Name)
		}
		if len(r.Hosts) == 0 && len(r.Categories) == 0 {
			return fmt.Errorf("policy: rule %q: needs hosts or categories", r.Name)
		}
		for j, h := range r.Hosts {
			n := NormalizeHost(h)
			if err := validPattern(n); err != nil {
				return fmt.Errorf("policy: rule %q: host %q: %w", r.Name, h, err)
			}
			r.Hosts[j] = n
		}
		if err := canonPaths(r.Paths); err != nil {
			return fmt.Errorf("policy: rule %q: %w", r.Name, err)
		}
		for j, m := range r.Methods {
			n := strings.ToUpper(strings.TrimSpace(m))
			if !tokenRe.MatchString(n) {
				return fmt.Errorf("policy: rule %q: method %q: must be a token", r.Name, m)
			}
			r.Methods[j] = n
		}
		if len(r.RequestHeaders) > 0 {
			norm := make(map[string]string, len(r.RequestHeaders))
			for name, pat := range r.RequestHeaders {
				n := strings.ToLower(strings.TrimSpace(name))
				if !tokenRe.MatchString(n) {
					return fmt.Errorf("policy: rule %q: request header %q: name must be a token", r.Name, name)
				}
				if _, dup := norm[n]; dup {
					return fmt.Errorf("policy: rule %q: request header %q: duplicate", r.Name, n)
				}
				if len(pat) > 256 {
					return fmt.Errorf("policy: rule %q: request header %q: value pattern too long", r.Name, n)
				}
				norm[n] = pat
			}
			r.RequestHeaders = norm
		}
		if err := checkNames(r.Users); err != nil {
			return fmt.Errorf("policy: rule %q: users: %w", r.Name, err)
		}
		if err := checkNames(r.Groups); err != nil {
			return fmt.Errorf("policy: rule %q: groups: %w", r.Name, err)
		}
		if anon && (len(r.Users) > 0 || len(r.Groups) > 0 || r.Require != "") {
			return fmt.Errorf("policy: rule %q: users, groups and require belong to org rules (top-level rules see traffic of no org)", r.Name)
		}
	}
	if err := rs.normalizeCategories(global); err != nil {
		return err
	}
	if err := rs.normalizeResponseRules(anon); err != nil {
		return err
	}
	if err := rs.normalizeDlpRules(anon); err != nil {
		return err
	}
	return nil
}

const (
	dlpDefaultMaxLen = 256
	dlpMaxMaxLen     = 4096
)

func (rs *Ruleset) normalizeDlpRules(anon bool) error {
	if rs.DlpRules == nil {
		rs.DlpRules = []DlpRule{}
	}
	seen := map[string]bool{}
	for i := range rs.DlpRules {
		r := &rs.DlpRules[i]
		r.Name = strings.TrimSpace(r.Name)
		where := fmt.Sprintf("policy: dlp rule #%d", i+1)
		if r.Name == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		if r.Name == "default" || strings.HasPrefix(r.Name, "dlp:") {
			return fmt.Errorf("%s: name %q is reserved", where, r.Name)
		}
		where = fmt.Sprintf("policy: dlp rule %q", r.Name)
		if seen[r.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		seen[r.Name] = true
		if r.Action != DlpAllow && r.Action != DlpMonitor && r.Action != DlpBlock {
			return fmt.Errorf("%s: action must be %q, %q or %q", where, DlpAllow, DlpMonitor, DlpBlock)
		}
		if len(r.Hosts) == 0 && len(r.Categories) == 0 {
			return fmt.Errorf("%s: needs hosts or categories", where)
		}
		for j, h := range r.Hosts {
			n := NormalizeHost(h)
			if err := validPattern(n); err != nil {
				return fmt.Errorf("%s: host %q: %w", where, h, err)
			}
			r.Hosts[j] = n
		}
		if err := canonPaths(r.Paths); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		for j, m := range r.Methods {
			n := strings.ToUpper(strings.TrimSpace(m))
			if !tokenRe.MatchString(n) {
				return fmt.Errorf("%s: method %q: must be a token", where, m)
			}
			r.Methods[j] = n
		}
		if err := checkNames(r.Users); err != nil {
			return fmt.Errorf("%s: users: %w", where, err)
		}
		if err := checkNames(r.Groups); err != nil {
			return fmt.Errorf("%s: groups: %w", where, err)
		}
		if anon && (len(r.Users) > 0 || len(r.Groups) > 0) {
			return fmt.Errorf("%s: users and groups belong to org rules", where)
		}
		if err := r.normalizeMatchers(where); err != nil {
			return err
		}
	}
	return nil
}

// normalizeMatchers checks what a rule looks for (ptproxy compiles the same
// regexes with Rust's regex crate, whose syntax RE2's matches).
func (r *DlpRule) normalizeMatchers(where string) error {
	for _, d := range r.Detectors {
		if !slices.Contains(DlpDetectors, d) {
			return fmt.Errorf("%s: unknown detector %q (known: %s)", where, d, strings.Join(DlpDetectors, ", "))
		}
	}
	pseen := map[string]bool{}
	for j := range r.Patterns {
		p := &r.Patterns[j]
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" || !tokenRe.MatchString(p.Name) {
			return fmt.Errorf("%s: pattern #%d: name must be a token", where, j+1)
		}
		if pseen[p.Name] {
			return fmt.Errorf("%s: pattern %q: duplicate name", where, p.Name)
		}
		pseen[p.Name] = true
		if _, err := regexp.Compile(p.Regex); err != nil || p.Regex == "" {
			return fmt.Errorf("%s: pattern %q: bad regex: %v", where, p.Name, err)
		}
		if p.MaxLen != nil && (*p.MaxLen < 1 || *p.MaxLen > dlpMaxMaxLen) {
			return fmt.Errorf("%s: pattern %q: max_len must be 1..%d", where, p.Name, dlpMaxMaxLen)
		}
	}
	for _, k := range r.Keywords {
		if k == "" || len(k) > dlpMaxMaxLen {
			return fmt.Errorf("%s: keywords must be 1..%d bytes", where, dlpMaxMaxLen)
		}
	}
	if r.MinMatches != nil && *r.MinMatches == 0 {
		return fmt.Errorf("%s: min_matches must be >= 1 (omit it for 1)", where)
	}
	// A block stops the body before any byte of the finding that fires it,
	// but the findings before the Nth would already have gone out.
	if r.Action == DlpBlock && r.MinMatches != nil && *r.MinMatches > 1 {
		return fmt.Errorf("%s: min_matches > 1 is for monitor rules (a block rule stops at its first finding)", where)
	}
	if r.Action != DlpAllow && len(r.Detectors) == 0 && len(r.Patterns) == 0 && len(r.Keywords) == 0 {
		return fmt.Errorf("%s: needs detectors, patterns or keywords", where)
	}
	return nil
}

// inScope mirrors ptproxy's in_scope: a response or DLP rule takes a host by
// its hosts, its categories, or (strict: it blocks or scans) a category it
// names whose trie is missing.
func inScope(hosts, rule []string, host string, cats HostCats, strict bool) bool {
	return anyMatch(hosts, host) || intersects(rule, cats.IDs) || (strict && intersects(rule, cats.Missing))
}

// DlpFor mirrors Rust Ruleset::dlp_for: every matching rule, in order, up to
// the first matching allow (which exempts from the rest).
func (rs *Ruleset) DlpFor(host string, cats HostCats, path, method string, u *User) []*DlpRule {
	host = NormalizeHost(host)
	var out []*DlpRule
	for i := range rs.DlpRules {
		r := &rs.DlpRules[i]
		if !IdentityMatch(r.Users, r.Groups, u) || !inScope(r.Hosts, r.Categories, host, cats, r.Action != DlpAllow) {
			continue
		}
		if len(r.Paths) > 0 && !slices.ContainsFunc(r.Paths, func(p string) bool { return PathMatches(p, path) }) {
			continue
		}
		if len(r.Methods) > 0 && !slices.ContainsFunc(r.Methods, func(m string) bool { return strings.EqualFold(m, method) }) {
			continue
		}
		if r.Action == DlpAllow {
			break
		}
		out = append(out, r)
	}
	return out
}

func (rs *Ruleset) normalizeResponseRules(anon bool) error {
	if rs.ResponseRules == nil {
		rs.ResponseRules = []ResponseRule{}
	}
	seen := map[string]bool{}
	for i := range rs.ResponseRules {
		r := &rs.ResponseRules[i]
		r.Name = strings.TrimSpace(r.Name)
		where := fmt.Sprintf("policy: response rule #%d", i+1)
		if r.Name == "" {
			return fmt.Errorf("%s: name is required", where)
		}
		if r.Name == "default" {
			return fmt.Errorf("%s: name %q is reserved", where, r.Name)
		}
		where = fmt.Sprintf("policy: response rule %q", r.Name)
		if seen[r.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		seen[r.Name] = true
		if !r.Action.valid() {
			return fmt.Errorf("%s: action must be %q or %q", where, Allow, Block)
		}
		if len(r.Hosts) == 0 && len(r.Categories) == 0 {
			return fmt.Errorf("%s: needs hosts or categories", where)
		}
		for j, h := range r.Hosts {
			n := NormalizeHost(h)
			if err := validPattern(n); err != nil {
				return fmt.Errorf("%s: host %q: %w", where, h, err)
			}
			r.Hosts[j] = n
		}
		if err := canonPaths(r.Paths); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		if err := checkNames(r.Users); err != nil {
			return fmt.Errorf("%s: users: %w", where, err)
		}
		if err := checkNames(r.Groups); err != nil {
			return fmt.Errorf("%s: groups: %w", where, err)
		}
		if anon && (len(r.Users) > 0 || len(r.Groups) > 0) {
			return fmt.Errorf("%s: users and groups belong to org rules", where)
		}
		for j, c := range r.ContentTypes {
			n := strings.ToLower(strings.TrimSpace(c))
			if !ctRe.MatchString(n) {
				return fmt.Errorf("%s: content_type %q: must be * , type/* or type/subtype", where, c)
			}
			r.ContentTypes[j] = n
		}
		for j, s := range r.Status {
			n := strings.ToLower(strings.TrimSpace(s))
			if !statusRe.MatchString(n) {
				return fmt.Errorf("%s: status %q: must be a 3-digit code (100-599) or \"Nxx\"", where, s)
			}
			r.Status[j] = n
		}
		if r.MaxBytes != nil && *r.MaxBytes == 0 {
			return fmt.Errorf("%s: max_bytes must be > 0 (omit it to not cap)", where)
		}
		// Require a response condition, else it is just a delayed request rule.
		if len(r.ContentTypes) == 0 && len(r.Status) == 0 && r.MaxBytes == nil {
			return fmt.Errorf("%s: needs at least one response condition (content_types, status, max_bytes)", where)
		}
	}
	return nil
}

// canonPaths validates path patterns and rewrites them in the form requests
// are compared in (CanonicalPattern).
func canonPaths(v []string) error {
	for i, p := range v {
		if len(p) > 512 {
			return fmt.Errorf("path %q: too long", p)
		}
		for _, c := range p {
			if c == ' ' || c == '?' || c == '#' {
				return fmt.Errorf("path %q: invalid character %q", p, c)
			}
		}
		c, err := CanonicalPattern(p)
		if err != nil {
			return err
		}
		v[i] = c
	}
	return nil
}

// unreserved: RFC 3986; an escape of one of these means the byte itself.
func unreserved(b byte) bool {
	return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9' || b == '-' || b == '.' || b == '_' || b == '~'
}

func unhex(b byte) (byte, bool) {
	switch {
	case '0' <= b && b <= '9':
		return b - '0', true
	case 'a' <= b && b <= 'f':
		return b - 'a' + 10, true
	case 'A' <= b && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}

// reencode mirrors ptproxy http.rs: %XX of an unreserved byte decoded, other
// escapes upper-case, bytes outside printable ASCII escaped. Refused: an
// escaped "/", "\\" or NUL, a raw "\\", control bytes, a "%" that is no escape.
func reencode(p string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '%' {
			var h, l byte
			ok := i+2 < len(p)
			if ok {
				var ok1, ok2 bool
				h, ok1 = unhex(p[i+1])
				l, ok2 = unhex(p[i+2])
				ok = ok1 && ok2
			}
			if !ok {
				return "", errors.New("bad percent-escape in path")
			}
			switch v := h<<4 | l; {
			case v == '/' || v == '\\' || v == 0:
				return "", errors.New("ambiguous escape in path (%2F, %5C or %00)")
			case unreserved(v):
				b.WriteByte(v)
			default:
				fmt.Fprintf(&b, "%%%02X", v)
			}
			i += 2
			continue
		}
		switch {
		case c == '\\':
			return "", errors.New("backslash in path")
		case c <= 0x1f || c == 0x7f:
			return "", errors.New("control character in path")
		case c >= 0x80:
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// CanonicalPath mirrors ptproxy's canonical_path: the one form of a request
// path that policy evaluates and the origin gets (re-encoded, "//" removed,
// "." and ".." resolved, never above the root; a trailing "/" kept).
func CanonicalPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", errors.New("path must start with /")
	}
	enc, err := reencode(p)
	if err != nil {
		return "", err
	}
	segs := strings.Split(enc, "/")[1:]
	var out []string
	trailing := false
	for i, s := range segs {
		last := i == len(segs)-1
		switch s {
		case "", ".":
			trailing = last
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			trailing = last
		default:
			out = append(out, s)
			trailing = false
		}
	}
	r := "/" + strings.Join(out, "/")
	if trailing && len(out) > 0 {
		r += "/"
	}
	return r, nil
}

// CanonicalPattern mirrors ptproxy's canonical_pattern: "/exact" or
// "/prefix*" re-encoded like CanonicalPath; "//" and whole "." / ".."
// segments are errors (a prefix may end in a partial one: "/a/.*").
func CanonicalPattern(pat string) (string, error) {
	prefix, isPrefix := strings.CutSuffix(pat, "*")
	star := ""
	if isPrefix {
		star = "*"
	}
	if !strings.HasPrefix(prefix, "/") {
		return "", fmt.Errorf("path %q: must start with /", pat)
	}
	if strings.Contains(prefix, "*") {
		return "", fmt.Errorf(`path %q: "*" only at the end`, pat)
	}
	enc, err := reencode(prefix)
	if err != nil {
		return "", fmt.Errorf("path %q: %v", pat, err)
	}
	segs := strings.Split(enc, "/")[1:]
	for i, s := range segs {
		last := i == len(segs)-1
		whole := !last || !isPrefix
		if (s == "" && !last) || (whole && (s == "." || s == "..")) {
			return "", fmt.Errorf(`path %q: not canonical (no "//", "." or ".." segments)`, pat)
		}
	}
	return enc + star, nil
}

// PathMatches mirrors ptproxy: "/exact" or "/prefix*"; query/fragment ignored.
// path is canonical (CanonicalPath) and pattern too (canonPaths, at Parse).
func PathMatches(pattern, path string) bool {
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(path, prefix)
	}
	return path == pattern
}

// HeaderValueMatches mirrors ptproxy: *substr* / prefix* / *suffix / exact,
// ASCII case-insensitive. "" and "*" match any value (presence is tested by
// the caller, which only calls this once the header exists).
// HeaderValuesMatch mirrors ptproxy's header_values_match: present, and the
// pattern matches one field line or one comma-separated element of one.
func HeaderValuesMatch(pattern string, values []string) bool {
	for _, v := range values {
		if HeaderValueMatches(pattern, v) {
			return true
		}
		if strings.Contains(v, ",") {
			for _, e := range strings.Split(v, ",") {
				if HeaderValueMatches(pattern, strings.TrimSpace(e)) {
					return true
				}
			}
		}
	}
	return false
}

func HeaderValueMatches(pattern, value string) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	p := strings.ToLower(pattern)
	v := strings.ToLower(value)
	core := strings.Trim(p, "*")
	pre := strings.HasPrefix(p, "*")
	suf := strings.HasSuffix(p, "*")
	switch {
	case pre && suf:
		return strings.Contains(v, core)
	case pre:
		return strings.HasSuffix(v, core)
	case suf:
		return strings.HasPrefix(v, core)
	default:
		return v == core
	}
}

// NormalizeContentType mirrors ptproxy: the lower-cased MIME type (no params).
func NormalizeContentType(v string) string {
	if i := strings.IndexByte(v, ';'); i >= 0 {
		v = v[:i]
	}
	return strings.ToLower(strings.TrimSpace(v))
}

// ContentTypeMatches mirrors ptproxy: "*"/"*/*" (any), "type/*" (prefix) or exact.
// ct must already be normalized.
func ContentTypeMatches(pattern, ct string) bool {
	pat := strings.ToLower(strings.TrimSpace(pattern))
	if pat == "*" || pat == "*/*" {
		return true
	}
	if prefix, ok := strings.CutSuffix(pat, "/*"); ok {
		t, _, _ := strings.Cut(ct, "/")
		return t == prefix
	}
	return ct == pat
}

// StatusMatches mirrors ptproxy: "NNN" exact or "Nxx" class.
func StatusMatches(pattern string, status int) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if d, ok := strings.CutSuffix(p, "xx"); ok {
		n, err := strconv.Atoi(d)
		return err == nil && n >= 1 && n <= 9 && status/100 == n
	}
	n, err := strconv.Atoi(p)
	return err == nil && n == status
}

// EvaluateResponse mirrors ptproxy's Policy::evaluate_response.
func (rs *Ruleset) EvaluateResponse(host string, cats HostCats, path string, u *User, resp Resp) RespAction {
	host = NormalizeHost(host)
	ct := NormalizeContentType(resp.ContentType)
	for _, r := range rs.ResponseRules {
		if !IdentityMatch(r.Users, r.Groups, u) || !inScope(r.Hosts, r.Categories, host, cats, r.Action == Block) {
			continue
		}
		if len(r.Paths) > 0 {
			if path == "" {
				continue
			}
			ok := false
			for _, pat := range r.Paths {
				if PathMatches(pat, path) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if len(r.ContentTypes) > 0 {
			if resp.ContentType == "" {
				continue
			}
			ok := false
			for _, pat := range r.ContentTypes {
				if ContentTypeMatches(pat, ct) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		if len(r.Status) > 0 {
			ok := false
			for _, s := range r.Status {
				if StatusMatches(s, resp.Status) {
					ok = true
					break
				}
			}
			if !ok {
				continue
			}
		}
		// Scope and head-known classifiers match.
		if r.Action == Allow {
			return RespAction{Kind: RespPass}
		}
		if r.MaxBytes == nil {
			return RespAction{Kind: RespBlock, Rule: r.Name}
		}
		limit := *r.MaxBytes
		switch {
		case resp.ContentLength < 0:
			return RespAction{Kind: RespCap, Rule: r.Name, Limit: limit}
		case uint64(resp.ContentLength) > limit:
			return RespAction{Kind: RespBlock, Rule: r.Name}
		default:
			continue // body small enough: this rule does not fire
		}
	}
	return RespAction{Kind: RespPass}
}

func (f *Firewall) normalize() error {
	if f.Default == "" {
		f.Default = Block
	}
	if !f.Default.valid() {
		return fmt.Errorf("policy: firewall.default must be %q or %q", Allow, Block)
	}
	if f.Rules == nil {
		f.Rules = []FwRule{}
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		where := fmt.Sprintf("policy: firewall rule #%d", i+1)
		if !ValidName(r.Name) || r.Name == "default" {
			return fmt.Errorf("%s: invalid name %q", where, r.Name)
		}
		where = fmt.Sprintf("policy: firewall rule %q", r.Name)
		if seen[r.Name] {
			return fmt.Errorf("%s: duplicate name", where)
		}
		seen[r.Name] = true
		if !r.Action.valid() {
			return fmt.Errorf("%s: action must be %q or %q", where, Allow, Block)
		}
		switch r.Proto {
		case "tcp", "udp":
		case "icmp", "any":
			if len(r.Ports) > 0 {
				return fmt.Errorf("%s: ports need proto tcp or udp", where)
			}
		default:
			return fmt.Errorf("%s: proto must be tcp, udp, icmp or any", where)
		}
		for _, port := range r.Ports {
			if port < 1 || port > 65535 {
				return fmt.Errorf("%s: bad port %d", where, port)
			}
		}
		if len(r.Dst) == 0 {
			return fmt.Errorf("%s: dst must not be empty (use \"any\")", where)
		}
		for j, d := range r.Dst {
			n, err := normalizeDst(d)
			if err != nil {
				return fmt.Errorf("%s: dst %q: %w", where, d, err)
			}
			r.Dst[j] = n
		}
		if err := checkNames(r.Users); err != nil {
			return fmt.Errorf("%s: users: %w", where, err)
		}
		if err := checkNames(r.Groups); err != nil {
			return fmt.Errorf("%s: groups: %w", where, err)
		}
	}
	return nil
}

func normalizeDst(d string) (string, error) {
	d = strings.TrimSpace(d)
	if d == "any" {
		return d, nil
	}
	if pfx, err := netip.ParsePrefix(d); err == nil {
		if !pfx.Addr().Is4() {
			return "", errors.New("IPv4 only")
		}
		return pfx.Masked().String(), nil
	}
	if a, err := netip.ParseAddr(d); err == nil {
		if !a.Is4() {
			return "", errors.New("IPv4 only")
		}
		return a.String() + "/32", nil
	}
	h := NormalizeHost(d)
	if strings.Contains(h, "*") || strings.Contains(h, ":") {
		return "", errors.New("must be any, an IPv4 address/CIDR or a host name")
	}
	if err := validPattern(h); err != nil {
		return "", err
	}
	return h, nil
}

// IdentityMatch reports whether u is selected by users/groups (both empty = everyone).
func IdentityMatch(users, groups []string, u *User) bool {
	r := Rule{Users: users, Groups: groups}
	return r.appliesTo(u)
}

func checkNames(names []string) error {
	for _, n := range names {
		if !ValidName(n) {
			return fmt.Errorf("invalid name %q", n)
		}
	}
	return nil
}

func (r *Rule) appliesTo(u *User) bool {
	if len(r.Users) == 0 && len(r.Groups) == 0 {
		return true
	}
	if u == nil {
		return false
	}
	if slices.Contains(r.Users, u.Name) {
		return true
	}
	for _, g := range r.Groups {
		if slices.Contains(u.Groups, g) {
			return true
		}
	}
	return false
}

func NormalizeHost(h string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(h), "."))
}

func validPattern(p string) error {
	if p == "*" {
		return nil
	}
	s := strings.TrimPrefix(p, "*.")
	if s == "" {
		return errors.New("empty")
	}
	if strings.Contains(s, "*") {
		return errors.New(`"*" is only allowed as "*" or a leading "*."`)
	}
	if strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return errors.New("empty label")
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == ':') {
			return fmt.Errorf("invalid character %q", c)
		}
	}
	return nil
}

func Match(pattern, host string) bool {
	if pattern == "*" {
		return true
	}
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		return len(host) > len(suffix) && strings.HasSuffix(host, suffix) && host[len(host)-len(suffix)-1] == '.'
	}
	return host == pattern
}

// Evaluate returns the action and the name of the deciding rule ("default" if
// none matched). req carries what is known; u is nil for anonymous.
// Requirement is the identity level the named rule demands ("" = none).
func (rs *Ruleset) Requirement(rule string) string {
	for _, r := range rs.Rules {
		if r.Name == rule {
			return r.Require
		}
	}
	return ""
}

// Evaluate mirrors the Rust Ruleset::evaluate. cats: the host's categories
// (from ptcatdb; the zero value = none known, nothing missing). A rule whose
// request conditions (or path exception) are not visible in req may apply to
// the requests inside: evaluation goes on, and if the outcomes left open
// differ, the most restrictive one is returned with Inner (inspect and decide
// per request; where impossible that outcome stands).
func (rs *Ruleset) Evaluate(host string, cats HostCats, req Req, u *User) Decision {
	host = NormalizeHost(host)
	names := cats.Names
	if len(names) == 0 {
		names = []string{host}
	}
	var open *Decision // strictest outcome passed over as unknown
	mixed := false
	settle := func(d Decision) Decision {
		if open == nil || (!mixed && sameOutcome(*open, d, rs)) {
			return d
		}
		out := d
		if strictness(*open, rs) > strictness(d, rs) {
			out = *open
		}
		out.Inner = true
		return out
	}
	for _, r := range rs.Rules {
		if !r.appliesTo(u) {
			continue
		}
		byHost := anyMatch(r.Hosts, host)
		byCat := intersects(r.Categories, cats.IDs)
		unavailable := r.Action == Block && intersects(r.Categories, cats.Missing)
		if !(byHost || byCat || unavailable) {
			continue
		}
		fit := r.matchesRequest(req)
		if fit == fitNo {
			continue
		}
		skip, unknownExcept := r.excepted(names, req.Path)
		if skip {
			continue
		}
		if unknownExcept {
			fit = fitUnknown
		}
		d := Decision{Action: r.Action, Rule: r.Name, Inner: r.Action == Warn, Unavailable: unavailable && !byHost && !byCat}
		if r.Action == Warn {
			d.WarnTTL = WarnTTLDefault
			if r.WarnTTL != nil {
				d.WarnTTL = *r.WarnTTL
			}
		}
		if fit == fitUnknown {
			if open == nil {
				open = &d
			} else {
				mixed = mixed || !sameOutcome(*open, d, rs)
				if strictness(d, rs) > strictness(*open, rs) {
					open = &d
				}
			}
			continue
		}
		return settle(d)
	}
	return settle(Decision{Action: rs.Default, Rule: "default"})
}

// strictness of an outcome: allow < allow needing a user < warn < block.
func strictness(d Decision, rs *Ruleset) int {
	switch {
	case d.Action == Block:
		return 3
	case d.Action == Warn:
		return 2
	case rs.Requirement(d.Rule) == LevelUser:
		return 1
	}
	return 0
}

func sameOutcome(a, b Decision, rs *Ruleset) bool {
	return strictness(a, rs) == strictness(b, rs)
}

type fit int

const (
	fitYes fit = iota
	fitNo
	fitUnknown // depends on what is not visible (path/method/headers at connection level)
)

// matchesRequest mirrors the Rust Rule::matches_request: no as soon as a
// visible dimension does not match, unknown when a constrained one is not
// visible, else yes.
func (r *Rule) matchesRequest(req Req) fit {
	unknown := false
	if len(r.Paths) > 0 {
		if req.Path == "" {
			unknown = true
		} else if !slices.ContainsFunc(r.Paths, func(p string) bool { return PathMatches(p, req.Path) }) {
			return fitNo
		}
	}
	if len(r.Methods) > 0 {
		if req.Method == "" {
			unknown = true
		} else if !slices.ContainsFunc(r.Methods, func(m string) bool { return strings.EqualFold(m, req.Method) }) {
			return fitNo
		}
	}
	if len(r.RequestHeaders) > 0 {
		if req.Headers == nil {
			unknown = true
		} else {
			for name, pat := range r.RequestHeaders {
				if !HeaderValuesMatch(pat, req.Headers[name]) {
					return fitNo
				}
			}
		}
	}
	if unknown {
		return fitUnknown
	}
	return fitYes
}

func anyMatch(patterns []string, host string) bool {
	for _, pat := range patterns {
		if Match(pat, host) {
			return true
		}
	}
	return false
}

// TLSModeFor: host lists first (bypass, inspect), then categories (bypass, inspect).
func (rs *Ruleset) TLSModeFor(host string, cats HostCats) TLSMode {
	host = NormalizeHost(host)
	switch {
	case anyMatch(rs.TLSInspection.Bypass, host):
		return TLSBypass
	case anyMatch(rs.TLSInspection.Inspect, host):
		return TLSInspect
	case intersects(rs.TLSInspection.BypassCategories, cats.IDs):
		return TLSBypass
	case intersects(rs.TLSInspection.InspectCategories, cats.IDs):
		return TLSInspect
	default:
		return rs.TLSInspection.Default
	}
}

func (p *Policy) Marshal() []byte {
	b, _ := json.MarshalIndent(p, "", "  ")
	return append(b, '\n')
}
