package policy

import (
	"bytes"
	"strings"
	"testing"
)

// Split takes a whole policy apart into its frame (every org active) and
// each org's contents (version 1): test fixtures are written as one policy.
func (p *Policy) Split() (*Frame, map[string]*Contents) {
	f := &Frame{
		Version: p.Version, RequireAuth: p.RequireAuth, Identity: p.Identity,
		WireGuard: p.WireGuard, Ruleset: p.Ruleset.clone(), Orgs: []OrgFrame{},
	}
	cs := map[string]*Contents{}
	for i := range p.Orgs {
		o := &p.Orgs[i]
		f.Orgs = append(f.Orgs, OrgFrame{
			ID: o.ID, Name: o.Name, LoginDomain: o.LoginDomain, State: OrgActive,
			FIB: o.FIB, WireGuard: o.WireGuard, Sites: frameSites(o.Sites),
		})
		cs[o.ID] = p.NormalizedContents(o.ID, 1)
	}
	return f, cs
}

func splitTwo(t *testing.T) (*Frame, map[string]*Contents) {
	t.Helper()
	p, err := Parse([]byte(twoOrgs(2)))
	if err != nil {
		t.Fatal(err)
	}
	f, cs := p.Split()
	// both parts survive their own encoding
	if f, err = ParseFrame(f.Marshal()); err != nil {
		t.Fatal(err)
	}
	for id, c := range cs {
		if cs[id], err = ParseContents(c.Marshal()); err != nil {
			t.Fatal(err)
		}
	}
	return f, cs
}

func TestSplitMergeRoundTrip(t *testing.T) {
	p, _ := Parse([]byte(twoOrgs(2)))
	f, cs := splitTwo(t)
	m, applied, rej, err := Merge(f, cs, nil)
	if err != nil || len(rej) != 0 || len(applied) != 2 {
		t.Fatalf("merge: %v %v %d", err, rej, len(applied))
	}
	if !bytes.Equal(m.Marshal(), p.Marshal()) {
		t.Errorf("split + merge changed the policy:\n%s\n---\n%s", m.Marshal(), p.Marshal())
	}
}

func TestMergeRejectsPerOrg(t *testing.T) {
	f, cs := splitTwo(t)
	good := map[string]*Contents{"oaaa": cs["oaaa"], "obbb": cs["obbb"]}

	// org B claims org A's device address: B's new version is refused, B
	// keeps its last good one, A is untouched
	bad := cs["obbb"].Clone()
	bad.Version = 2
	bad.Devices = append(bad.Devices, Device{IP: "10.2.1.2", User: "bob"})
	m, applied, rej, err := Merge(f, map[string]*Contents{"oaaa": cs["oaaa"], "obbb": bad}, good)
	if err != nil {
		t.Fatal(err)
	}
	if len(rej) != 1 || rej[0].Org != "obbb" || rej[0].Version != 2 || rej[0].Kept != 1 || rej[0].Error == "" {
		t.Fatalf("rejections: %+v", rej)
	}
	if applied["obbb"].Version != 1 || len(m.OrgByID("obbb").Devices) != 1 || len(m.OrgByID("oaaa").Devices) != 1 {
		t.Error("B keeps v1, A unchanged")
	}

	// a key another org has already: the one applied first keeps it, even
	// if the newcomer sorts first
	stolen := cs["oaaa"].Clone()
	stolen.Version = 2
	stolen.Devices[0].WgKey = cs["obbb"].Devices[0].WgKey
	_, applied, rej, _ = Merge(f, map[string]*Contents{"oaaa": stolen, "obbb": cs["obbb"]}, good)
	if len(rej) != 1 || rej[0].Org != "oaaa" || applied["oaaa"].Version != 1 || applied["obbb"] == nil {
		t.Fatalf("key collision: %+v", rej)
	}

	// no good version and a bad candidate: the org is blocked, not dropped
	m, applied, rej, _ = Merge(f, map[string]*Contents{"oaaa": cs["oaaa"], "obbb": bad}, nil)
	if len(rej) != 1 || rej[0].Kept != 0 || applied["obbb"] != nil {
		t.Fatalf("no fallback: %+v", rej)
	}
	b := m.OrgByID("obbb")
	if b == nil || b.Default != Block || len(b.Users) != 0 || b.Firewall.Default != Block {
		t.Errorf("an org without contents is blocked: %+v", b)
	}
}

func TestSuspended(t *testing.T) {
	f, cs := splitTwo(t)
	f.OrgByID("oaaa").State = OrgSuspended
	m, _, rej, err := Merge(f, cs, nil)
	if err != nil || len(rej) != 0 {
		t.Fatal(err, rej)
	}
	a := m.OrgByID("oaaa")
	if a.Default != Block || len(a.Rules) != 0 || len(a.PrivateApps) != 0 || a.Firewall.Default != Block {
		t.Error("a suspended org's traffic is blocked")
	}
	// its devices still tie traffic to it (not to the top level)
	if og := m.OriginOf("10.2.1.2"); og.Org != a {
		t.Error("a suspended org's devices are still its")
	}
	f.OrgByID("oaaa").State = ""
	if _, _, _, err := Merge(f, cs, nil); err == nil || !strings.Contains(err.Error(), "state") {
		t.Errorf("state is required: %v", err)
	}
}

func TestFrameOnly(t *testing.T) {
	f, cs := splitTwo(t)
	// contents never reach the frame and vice versa
	if bytes.Contains(f.Marshal(), []byte("alice")) || bytes.Contains(cs["oaaa"].Marshal(), []byte("pt1")) {
		t.Error("frame and contents are disjoint")
	}
	// an org's contents cannot leave its tunnel net
	c := cs["obbb"].Clone()
	c.Devices[0].IP = "10.2.1.9"
	if err := f.Check("obbb", c, map[string]*Contents{"oaaa": cs["oaaa"]}); err == nil {
		t.Error("device outside the org's tunnel net accepted")
	}
	if err := f.Check("obbb", cs["obbb"], map[string]*Contents{"oaaa": cs["oaaa"]}); err != nil {
		t.Error(err)
	}
	if _, err := ParseContents([]byte(`{"version":1,"fib":3}`)); err == nil {
		t.Error("frame keys are not contents")
	}
	if _, err := ParseFrame([]byte(`{"version":1,"default":"block","orgs":[{"id":"oaaa","name":"a","state":"active","fib":1,"users":[]}]}`)); err == nil {
		t.Error("contents keys are not frame")
	}
}

func TestWgSites(t *testing.T) {
	f, cs := splitTwo(t)
	site := func(name, ip, key string, src ...string) Site {
		return Site{Name: name, Kind: SiteWG, IP: ip, WgKey: key, Sources: src}
	}
	with := func(org string, s ...Site) map[string]*Contents {
		out := map[string]*Contents{}
		for id, c := range cs {
			out[id] = c.Clone()
		}
		out[org].Sites = append(out[org].Sites, s...)
		return out
	}
	// a's branch on its own tunnel: its traffic is a's, its router's too
	m, err := f.Assemble(with("oaaa", site("branch", "10.2.1.9", k("S"), "10.5.1.0/24")))
	if err != nil {
		t.Fatal(err)
	}
	if og := m.OriginOf("10.5.1.33"); og.Org == nil || og.Org.ID != "oaaa" || og.Site == nil || og.Site.Name != "branch" || og.Channel != "" {
		t.Errorf("site origin: %+v", og)
	}
	if og := m.OriginOf("10.2.1.9"); og.Org == nil || og.Org.ID != "oaaa" || og.Site == nil {
		t.Errorf("router origin: %+v", og)
	}
	// round trip: contents keep it, the frame does not
	if c := m.NormalizedContents("oaaa", 2); len(c.Sites) != 1 || c.Sites[0].Kind != SiteWG {
		t.Errorf("contents: %+v", c.Sites)
	}
	for _, bad := range []struct {
		why string
		s   Site
		org string
	}{
		{"another org's site prefix", site("x", "10.2.2.9", k("T"), "10.1.0.0/25"), "obbb"},
		{"inside the pool", site("x", "10.2.1.9", k("S"), "10.2.200.0/24"), "oaaa"},
		{"outside the tunnel net", site("x", "10.2.2.9", k("S"), "10.5.1.0/24"), "oaaa"},
		{"the gateway's address", site("x", "10.2.1.1", k("S"), "10.5.1.0/24"), "oaaa"},
		{"a device's key", site("x", "10.2.1.9", k("A"), "10.5.1.0/24"), "oaaa"},
		{"a connector's address", site("x", "10.2.1.3", k("S"), "10.5.1.0/24"), "oaaa"},
		{"over a connector's route", site("x", "10.2.1.9", k("S"), "10.4.0.0/16"), "oaaa"},
		{"no key", site("x", "10.2.1.9", "", "10.5.1.0/24"), "oaaa"},
	} {
		if _, err := f.Assemble(with(bad.org, bad.s)); err == nil {
			t.Errorf("%s: accepted", bad.why)
		}
	}
	// a wg site in the frame, an ip site in the contents: refused
	f2 := f.Clone()
	f2.OrgByID("oaaa").Sites = append(f2.OrgByID("oaaa").Sites, site("x", "10.2.1.9", k("S"), "10.5.1.0/24"))
	if _, err := f2.Assemble(cs); err == nil || !strings.Contains(err.Error(), "the org's") {
		t.Errorf("wg site in the frame: %v", err)
	}
	if _, err := f.Assemble(with("obbb", Site{Name: "lan", Kind: SiteIP, Sources: []string{"10.9.0.0/24"}})); err == nil || !strings.Contains(err.Error(), "operator's") {
		t.Errorf("ip site in the contents: %v", err)
	}
	// two orgs, the same prefix: the one applied first keeps it
	both := with("oaaa", site("branch", "10.2.1.9", k("S"), "10.5.1.0/24"))
	both["obbb"].Sites = []Site{site("steal", "10.2.2.9", k("T"), "10.5.1.0/25")}
	both["obbb"].Version = 2
	good := with("oaaa", site("branch", "10.2.1.9", k("S"), "10.5.1.0/24"))
	_, applied, rej, err := Merge(f, both, good)
	if err != nil || len(rej) != 1 || rej[0].Org != "obbb" || len(applied["obbb"].Sites) != 0 {
		t.Errorf("prefix collision: %v %+v", err, rej)
	}
}
