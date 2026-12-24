package policy

// URL categories in policies: what a rule may name, overrides, and the
// evaluation inputs. Classification itself (host → categories, site
// aliases, recategorize) is ptcatdb's (Rust, portti/catdb): ptctl links it over
// cgo and hands its answers in as HostCats; this package stays pure Go
// (ptagent uses it too).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

// WarnTTLDefault: how long a warn rule's continue lasts when not given (s).
const WarnTTLDefault = 3600

var catIDRe = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// CustomCategory: an org's own category (only reached by recategorize).
type CustomCategory struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

// Recategorize: hosts (patterns) whose categories are these instead of
// the database's (first match wins; empty = uncategorized).
type Recategorize struct {
	Hosts      []string `json:"hosts"`
	Categories []string `json:"categories"`
}

// Except: where a rule does not apply.
type Except struct {
	Hosts []string `json:"hosts"`
	Paths []string `json:"paths,omitempty"`
}

// HostCats: a host's categories as ptcatdb answered them. Names: the host
// and what it is called under its site aliases (empty = the host only).
type HostCats struct {
	IDs     []string `json:"categories"`
	Missing []string `json:"missing"`
	Names   []string `json:"names"`
}

// Decision mirrors the Rust Decision.
type Decision struct {
	Action Action `json:"action"`
	Rule   string `json:"rule"`
	// Inner: at connection level the requests inside may be decided
	// otherwise (a path exception, a warn page): inspect when possible.
	Inner       bool   `json:"inner,omitempty"`
	WarnTTL     uint64 `json:"warn_ttl,omitempty"`
	Unavailable bool   `json:"unavailable,omitempty"`
}

// Categories validates what policies say about URL categories, when set
// (ptctl sets it to ptcatdb). Nil (ptagent): ids are only checked for form;
// ptctl has validated what it serves, and ptproxy checks again.
var Categories interface {
	// Known: a predefined category id.
	Known(id string) bool
	// CheckSpec: custom_categories / recategorize / site_aliases of a
	// ruleset (with the global aliases), as ptcatdb would prepare them.
	CheckSpec(spec []byte) error
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// excepted: skip the rule (an exception matches host and path), or decide
// per request (inner: an exception with paths matches the host, the path is
// not seen here).
func (r *Rule) excepted(names []string, path string) (skip, inner bool) {
	for _, e := range r.Except {
		hit := false
		for _, n := range names {
			if anyMatch(e.Hosts, n) {
				hit = true
				break
			}
		}
		if !hit {
			continue
		}
		if len(e.Paths) == 0 {
			return true, false
		}
		if path == "" {
			inner = true
			continue
		}
		for _, p := range e.Paths {
			if PathMatches(p, path) {
				return true, false
			}
		}
	}
	return false, inner
}

// Spec is what ptcatdb prepares for a ruleset (global aliases first).
func (rs *Ruleset) Spec(global [][]string) []byte {
	custom, recat := rs.CustomCategories, rs.Recategorize
	if custom == nil {
		custom = []CustomCategory{}
	}
	if recat == nil {
		recat = []Recategorize{}
	}
	b, _ := json.Marshal(struct {
		Custom  []CustomCategory `json:"custom_categories"`
		Recat   []Recategorize   `json:"recategorize"`
		Aliases [][]string       `json:"site_aliases"`
	}{custom, recat, append(append([][]string{}, global...), rs.SiteAliases...)})
	return b
}

func (rs *Ruleset) normalizeCategories(global [][]string) error {
	custom := map[string]bool{}
	for _, c := range rs.CustomCategories {
		if !catIDRe.MatchString(c.ID) || custom[c.ID] || (Categories != nil && Categories.Known(c.ID)) {
			return fmt.Errorf("policy: custom category %q: bad, duplicate or predefined id", c.ID)
		}
		custom[c.ID] = true
	}
	known := func(id string) bool {
		if custom[id] {
			return true
		}
		if Categories != nil {
			return Categories.Known(id)
		}
		return catIDRe.MatchString(id)
	}
	check := func(where string, ids []string) error {
		for _, id := range ids {
			if !known(id) {
				return fmt.Errorf("policy: %s: unknown category %q", where, id)
			}
		}
		return nil
	}
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if err := check(fmt.Sprintf("rule %q", r.Name), r.Categories); err != nil {
			return err
		}
		switch {
		case r.WarnTTL != nil && r.Action != Warn:
			return fmt.Errorf("policy: rule %q: warn_ttl is for warn rules", r.Name)
		case r.WarnTTL != nil && (*r.WarnTTL < 60 || *r.WarnTTL > 7*86400):
			return fmt.Errorf("policy: rule %q: warn_ttl must be 60..604800", r.Name)
		}
		for j := range r.Except {
			e := &r.Except[j]
			if len(e.Hosts) == 0 {
				return fmt.Errorf("policy: rule %q: an except needs hosts", r.Name)
			}
			for k, h := range e.Hosts {
				n := NormalizeHost(h)
				if err := validPattern(n); err != nil {
					return fmt.Errorf("policy: rule %q: except host %q: %w", r.Name, h, err)
				}
				e.Hosts[k] = n
			}
			for _, p := range e.Paths {
				if err := validPath(p); err != nil {
					return fmt.Errorf("policy: rule %q: except path %q: %w", r.Name, p, err)
				}
			}
		}
	}
	for _, r := range rs.ResponseRules {
		if err := check(fmt.Sprintf("response rule %q", r.Name), r.Categories); err != nil {
			return err
		}
	}
	for _, r := range rs.DlpRules {
		if err := check(fmt.Sprintf("dlp rule %q", r.Name), r.Categories); err != nil {
			return err
		}
	}
	t := &rs.TLSInspection
	if err := check("tls_inspection", append(append([]string{}, t.InspectCategories...), t.BypassCategories...)); err != nil {
		return err
	}
	for i := range rs.Recategorize {
		rc := &rs.Recategorize[i]
		if len(rc.Hosts) == 0 {
			return fmt.Errorf("policy: recategorize #%d: no hosts", i+1)
		}
		for k, h := range rc.Hosts {
			n := NormalizeHost(h)
			if err := validPattern(n); err != nil {
				return fmt.Errorf("policy: recategorize host %q: %w", h, err)
			}
			rc.Hosts[k] = n
		}
		if rc.Categories == nil {
			rc.Categories = []string{}
		}
	}
	if Categories != nil {
		if err := Categories.CheckSpec(rs.Spec(global)); err != nil {
			return fmt.Errorf("policy: %w", err)
		}
	}
	return nil
}

// CategoryIDs: the predefined/custom ids this ruleset names (request,
// response and DLP rules, TLS).
func (rs *Ruleset) CategoryIDs() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ids []string) {
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	for _, r := range rs.Rules {
		add(r.Categories)
	}
	for _, r := range rs.ResponseRules {
		add(r.Categories)
	}
	for _, r := range rs.DlpRules {
		add(r.Categories)
	}
	add(rs.TLSInspection.InspectCategories)
	add(rs.TLSInspection.BypassCategories)
	return out
}

// CategoryIDs: every category id named anywhere in the policy (ptagent
// fetches the tries of the predefined ones).
func (p *Policy) CategoryIDs() []string {
	seen := map[string]bool{}
	var out []string
	for _, rs := range append([]*Ruleset{&p.Ruleset}, p.orgRulesets()...) {
		custom := map[string]bool{}
		for _, c := range rs.CustomCategories {
			custom[c.ID] = true
		}
		for _, id := range rs.CategoryIDs() {
			if !custom[id] && !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	return out
}

func (p *Policy) orgRulesets() []*Ruleset {
	v := make([]*Ruleset, len(p.Orgs))
	for i := range p.Orgs {
		v[i] = &p.Orgs[i].Ruleset
	}
	return v
}
