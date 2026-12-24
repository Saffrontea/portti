package policy

// The policy ptproxy reads is made of two parts that two different planes own
// (docs/org-plane.md):
//
//   - the Frame, the operator's (ptctl): the org registry (ids, names, login
//     domains, state) with what the platform allocated to each org (FIB,
//     tunnel, sites), and the top level (require_auth, identity, the shared
//     WireGuard settings, the ruleset of traffic of no org);
//   - one Contents per org, the org's own (the org API): its directory,
//     devices, connectors, private apps and ruleset.
//
// Merge puts them together into a Policy, validated as a whole with the
// same code as before. No process writes both parts; the gateway's agent
// merges them, and an org whose contents do not fit its frame keeps its last
// good contents (or none) without affecting the other orgs.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// Org states.
const (
	OrgActive    = "active"
	OrgSuspended = "suspended" // traffic blocked (fail-closed), contents kept
)

// Frame is the operator's part of the policy.
type Frame struct {
	Version     uint64    `json:"version"`
	RequireAuth bool      `json:"require_auth"`
	Identity    Identity  `json:"identity"`
	WireGuard   WireGuard `json:"wireguard"`
	Ruleset
	Orgs []OrgFrame `json:"orgs"`
}

// OrgFrame is an org as the registry has it. The allocations (FIB,
// WireGuard, Sites) are the platform's: assigned when the org is created,
// never typed by anyone.
type OrgFrame struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	LoginDomain string       `json:"login_domain,omitempty"`
	State       string       `json:"state"`
	FIB         int          `json:"fib"`
	WireGuard   OrgWireGuard `json:"wireguard"`
	// Sites tie traffic to the org by where it comes from (source
	// prefixes) on networks the operator set up (kinds ip, gre, ipsec): the
	// operator's, since a prefix an org could name itself there could
	// capture another org's traffic. The org's own links (kind wg) are in
	// its contents.
	Sites []Site `json:"sites"`
}

// Contents is an org's own part. Version is the org's own counter (the org
// API's), independent of the frame's.
type Contents struct {
	Version    uint64      `json:"version"`
	Admins     Admins      `json:"admins"`
	Groups     []Group     `json:"groups"`
	Users      []User      `json:"users"`
	Devices    []Device    `json:"devices"`
	Connectors []Connector `json:"connectors"`
	// Sites: the org's site-to-site links (kind wg only), made by enrollment.
	Sites       []Site       `json:"sites"`
	PrivateApps []PrivateApp `json:"private_apps"`
	Ruleset
}

// strict decodes one JSON object into v, refusing unknown keys and
// trailing data.
func strict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON object")
	}
	return nil
}

// ParseFrame decodes a frame strictly and validates it on its own (every
// org with empty contents).
func ParseFrame(b []byte) (*Frame, error) {
	f := Frame{RequireAuth: true} // kept when the document omits it
	if err := strict(b, &f); err != nil {
		return nil, fmt.Errorf("frame: %w", err)
	}
	p, err := f.assemble(nil)
	if err != nil {
		return nil, err
	}
	f.takeNormalized(p)
	return &f, nil
}

// ParseContents decodes an org's contents strictly. They are validated
// only against a frame (Merge, or Frame.Check).
func ParseContents(b []byte) (*Contents, error) {
	var c Contents
	if err := strict(b, &c); err != nil {
		return nil, fmt.Errorf("contents: %w", err)
	}
	return &c, nil
}

func (f *Frame) Marshal() []byte {
	b, _ := json.MarshalIndent(f, "", "  ")
	return append(b, '\n')
}

func (c *Contents) Marshal() []byte {
	b, _ := json.MarshalIndent(c, "", "  ")
	return append(b, '\n')
}

// Clone returns a deep copy.
func (c *Contents) Clone() *Contents {
	var out Contents
	if err := json.Unmarshal(c.Marshal(), &out); err != nil {
		panic(err)
	}
	return &out
}

func (f *Frame) Clone() *Frame {
	out := Frame{}
	if err := json.Unmarshal(f.Marshal(), &out); err != nil {
		panic(err)
	}
	return &out
}

// OrgByID finds an org of the registry.
func (f *Frame) OrgByID(id string) *OrgFrame {
	for i := range f.Orgs {
		if f.Orgs[i].ID == id {
			return &f.Orgs[i]
		}
	}
	return nil
}

// blocked is what an org gets when it is suspended, or has no contents
// that fit its frame: nothing of it is allowed (its traffic stays tied to
// it, so it does not fall to the top-level ruleset).
func blocked() Ruleset {
	return Ruleset{Default: Block, Firewall: Firewall{Default: Block}}
}

// org builds the policy's org from its frame and contents (nil = none).
// The contents are copied: assembling never changes the caller's.
func (of *OrgFrame) org(c *Contents) Org {
	o := Org{
		ID: of.ID, Name: of.Name, LoginDomain: of.LoginDomain, FIB: of.FIB,
		WireGuard: of.WireGuard, Sites: slices.Clone(of.Sites),
		Ruleset: blocked(),
	}
	if c == nil {
		return o
	}
	c = c.Clone()
	o.Admins, o.Groups, o.Users, o.Devices = c.Admins, c.Groups, c.Users, c.Devices
	o.Connectors, o.PrivateApps = c.Connectors, c.PrivateApps
	o.Sites = append(o.Sites, c.Sites...)
	if of.State == OrgActive {
		o.Ruleset = c.Ruleset
	} else {
		// the directory stays (devices keep tying traffic to the org) but
		// nothing passes, private apps included
		o.PrivateApps = []PrivateApp{}
	}
	return o
}

// assemble builds and validates the policy of the frame with these contents
// per org (missing = none).
func (f *Frame) assemble(cs map[string]*Contents) (*Policy, error) {
	p := &Policy{
		Version: f.Version, RequireAuth: f.RequireAuth, Identity: f.Identity,
		WireGuard: f.WireGuard, Ruleset: f.Ruleset.clone(), Orgs: make([]Org, 0, len(f.Orgs)),
	}
	for i := range f.Orgs {
		of := &f.Orgs[i]
		switch of.State {
		case OrgActive, OrgSuspended:
		default:
			return nil, fmt.Errorf("policy: org %s: state must be %q or %q", of.ID, OrgActive, OrgSuspended)
		}
		for _, st := range of.Sites {
			if st.Kind == SiteWG {
				return nil, fmt.Errorf("policy: org %s: site %s: a wg site is the org's (its contents), not the frame's", of.ID, st.Name)
			}
		}
		if c := cs[of.ID]; c != nil {
			for _, st := range c.Sites {
				if st.Kind != SiteWG {
					return nil, fmt.Errorf("policy: org %s: site %s: only wg sites are the org's; kind %q is the operator's", of.ID, st.Name, st.Kind)
				}
			}
		}
		p.Orgs = append(p.Orgs, of.org(cs[of.ID]))
	}
	if err := p.Normalize(); err != nil {
		return nil, err
	}
	return p, nil
}

// Assemble builds the policy of the frame with these contents per org
// (missing = none, blocked), validated as a whole.
func (f *Frame) Assemble(cs map[string]*Contents) (*Policy, error) { return f.assemble(cs) }

// Policy is the frame's policy with no org contents (every org blocked):
// what the top level decides, for tests of traffic of no org.
func (f *Frame) Policy() (*Policy, error) { return f.assemble(nil) }

// takeNormalized copies the normalized frame parts back from p.
func (f *Frame) takeNormalized(p *Policy) {
	f.WireGuard, f.Ruleset = p.WireGuard, p.Ruleset.clone()
	for i := range f.Orgs {
		o := &p.Orgs[i]
		of := &f.Orgs[i]
		of.Name, of.LoginDomain, of.WireGuard, of.Sites = o.Name, o.LoginDomain, o.WireGuard, frameSites(o.Sites)
	}
}

// frameSites: the sites of the operator's kinds.
func frameSites(all []Site) []Site {
	out := []Site{}
	for _, st := range all {
		if st.Kind != SiteWG {
			out = append(out, st)
		}
	}
	return out
}

func (rs *Ruleset) clone() Ruleset {
	b, _ := json.Marshal(rs)
	var out Ruleset
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// Check validates one org's contents in this frame together with the other
// orgs' contents (others, which need not include org). It is what the org
// API runs on every write.
func (f *Frame) Check(org string, c *Contents, others map[string]*Contents) error {
	if f.OrgByID(org) == nil {
		return fmt.Errorf("policy: no org %s", org)
	}
	cs := maps.Clone(others)
	if cs == nil {
		cs = map[string]*Contents{}
	}
	cs[org] = c
	_, err := f.assemble(cs)
	return err
}

// NormalizedContents returns org's contents as the policy p holds them
// (names and addresses in their normal form), with version v.
func (p *Policy) NormalizedContents(org string, v uint64) *Contents {
	o := p.OrgByID(org)
	if o == nil {
		return nil
	}
	c := &Contents{
		Version: v, Admins: o.Admins, Groups: o.Groups, Users: o.Users, Devices: o.Devices,
		Connectors: o.Connectors, Sites: []Site{}, PrivateApps: o.PrivateApps, Ruleset: o.Ruleset,
	}
	for _, st := range o.Sites {
		if st.Kind == SiteWG {
			c.Sites = append(c.Sites, st)
		}
	}
	return c.Clone()
}

// Rejection says why an org's contents were not applied.
type Rejection struct {
	Org     string `json:"org"`
	Version uint64 `json:"version"`
	Error   string `json:"error"`
	// Kept is the version that stays applied (0 = none: the org is blocked).
	Kept uint64 `json:"kept"`
}

// Merge builds the policy from the frame and the orgs' contents.
// candidates are the newest contents (per org id); good the ones applied
// so far. Each org gets its candidate if it fits the frame and what is
// already accepted, else its last good contents, else none (blocked).
// Already applied contents are placed first, so a new version of one org
// cannot push out what another org already has (an address or key it
// claims too). It fails only when the frame itself does not validate.
//
// It returns the policy, the contents applied per org and the rejections.
func Merge(f *Frame, candidates, good map[string]*Contents) (*Policy, map[string]*Contents, []Rejection, error) {
	if _, err := f.assemble(nil); err != nil {
		return nil, nil, nil, err
	}
	applied := map[string]*Contents{}
	var rej []Rejection
	try := func(id string, c *Contents) bool {
		applied[id] = c
		if _, err := f.assemble(applied); err != nil {
			delete(applied, id)
			return false
		}
		return true
	}
	// first what is applied already, then the new versions
	for _, of := range f.Orgs {
		if g := good[of.ID]; g != nil {
			try(of.ID, g)
		}
	}
	for _, of := range f.Orgs {
		c := candidates[of.ID]
		if c == nil {
			continue
		}
		if g := applied[of.ID]; g != nil && g.Version == c.Version {
			continue
		}
		prev := applied[of.ID]
		delete(applied, of.ID)
		if try(of.ID, c) {
			continue
		}
		// the reason, from the candidate checked alone with what is accepted
		probe := maps.Clone(applied)
		probe[of.ID] = c
		_, err := f.assemble(probe)
		r := Rejection{Org: of.ID, Version: c.Version, Error: strings.TrimPrefix(fmt.Sprint(err), "policy: ")}
		if prev != nil {
			applied[of.ID] = prev
			r.Kept = prev.Version
		}
		rej = append(rej, r)
	}
	p, err := f.assemble(applied)
	if err != nil { // cannot happen: every step validated
		return nil, nil, nil, err
	}
	return p, applied, rej, nil
}
