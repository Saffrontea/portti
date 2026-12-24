package policy

import (
	"strings"
	"testing"
)

// Same cases as ptproxy policy.rs category_tests (categories given as ptcatdb
// would answer them).
func TestCategoryRules(t *testing.T) {
	p, err := Parse([]byte(`{"default":"allow",
		"custom_categories":[{"id":"partner","name":"Partner"}],
		"recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]}],
		"site_aliases":[["casino.example","casino.test"]],
		"rules":[
		  {"name":"no-gambling","action":"block","categories":["gambling"],
		   "except":[{"hosts":["lotto.example"]},{"hosts":["casino.test"],"paths":["/help*"]}]},
		  {"name":"warn-games","action":"warn","categories":["games"],"warn_ttl":600},
		  {"name":"partners","action":"block","categories":["partner"],"hosts":["extra.example"]}],
		"tls_inspection":{"default":"inspect","bypass_categories":["gambling"],"inspect":["casino.example"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	rs := &p.Ruleset
	gam := func(names ...string) HostCats { return HostCats{IDs: []string{"gambling"}, Names: names} }
	cases := []struct {
		host string
		cats HostCats
		path string
		want Decision
	}{
		{"www.casino.example", gam("www.casino.example", "www.casino.test"), "/", Decision{Action: Block, Rule: "no-gambling"}},
		{"lotto.example", gam(), "", Decision{Action: Allow, Rule: "default"}},
		{"casino.test", gam("casino.test", "casino.example"), "/help/x", Decision{Action: Allow, Rule: "default"}},
		{"casino.test", gam("casino.test", "casino.example"), "/play", Decision{Action: Block, Rule: "no-gambling"}},
		{"casino.test", gam("casino.test", "casino.example"), "", Decision{Action: Block, Rule: "no-gambling", Inner: true}},
		{"casino.example", gam("casino.example", "casino.test"), "", Decision{Action: Block, Rule: "no-gambling", Inner: true}},
		{"play.example", HostCats{IDs: []string{"games"}}, "", Decision{Action: Warn, Rule: "warn-games", Inner: true, WarnTTL: 600}},
		{"a.partner.example", HostCats{IDs: []string{"partner"}}, "", Decision{Action: Block, Rule: "partners"}},
		{"extra.example", HostCats{IDs: []string{"uncategorized"}}, "", Decision{Action: Block, Rule: "partners"}},
		{"x.example", HostCats{Missing: []string{"gambling", "games"}}, "", Decision{Action: Block, Rule: "no-gambling", Unavailable: true}},
	}
	for _, c := range cases {
		if got := rs.Evaluate(c.host, c.cats, Req{Path: c.path}, nil); got != c.want {
			t.Errorf("%s %q: %+v want %+v", c.host, c.path, got, c.want)
		}
	}
	if m := rs.TLSModeFor("casino.example", gam()); m != TLSInspect {
		t.Error("host list before categories", m)
	}
	if m := rs.TLSModeFor("lotto.example", gam()); m != TLSBypass {
		t.Error("bypass by category", m)
	}
	if ids := p.CategoryIDs(); len(ids) != 2 || ids[0] != "gambling" || ids[1] != "games" {
		t.Error("referenced predefined ids", ids)
	}
	for _, js := range []string{
		`"rules":[{"name":"x","action":"block"}]`,
		`"rules":[{"name":"x","action":"allow","hosts":["a"],"warn_ttl":600}]`,
		`"rules":[{"name":"x","action":"warn","hosts":["a"],"warn_ttl":5}]`,
		`"rules":[{"name":"x","action":"block","hosts":["a"],"except":[{"hosts":[]}]}]`,
		`"response_rules":[{"name":"x","action":"warn","hosts":["a"],"status":["5xx"]}]`,
		`"rules":[{"name":"x","action":"block","categories":["Bad Id"]}]`,
		`"custom_categories":[{"id":"a"},{"id":"a"}]`,
	} {
		if _, err := Parse([]byte(`{"default":"allow",` + js + `}`)); err == nil {
			t.Errorf("accepted %s", js)
		}
	}
}

// Same cases as ptproxy policy.rs response_and_dlp_rules_by_category.
func TestCategoryPhases(t *testing.T) {
	p, err := Parse([]byte(`{"default":"allow",
		"custom_categories":[{"id":"partner"}],
		"recategorize":[{"hosts":["*.partner.example"],"categories":["partner"]}],
		"response_rules":[
		  {"name":"games-ok","action":"allow","categories":["games"],"content_types":["*"]},
		  {"name":"no-exe","action":"block","categories":["gambling","partner"],"hosts":["dl.example"],"content_types":["application/x-msdownload"]},
		  {"name":"adult-big","action":"block","categories":["adult"],"max_bytes":1000}],
		"dlp_rules":[
		  {"name":"partner-ok","action":"allow","categories":["partner"]},
		  {"name":"social-skip","action":"allow","categories":["social"]},
		  {"name":"gamble-cards","action":"block","categories":["gambling"],"detectors":["credit_card"]},
		  {"name":"secrets","action":"monitor","hosts":["*"],"detectors":["secrets"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	rs := &p.Ruleset
	missing := []string{"adult", "social"} // not held, as ptcatdb would answer
	of := func(ids ...string) HostCats { return HostCats{IDs: ids, Missing: missing} }
	exe := Resp{Status: 200, ContentType: "application/x-msdownload", ContentLength: 10}
	small := Resp{Status: 200, ContentType: "text/html", ContentLength: 10}
	big := Resp{Status: 200, ContentType: "text/html", ContentLength: 5000}
	rule := func(h string, c HostCats, r Resp) string {
		a := rs.EvaluateResponse(h, c, "/", nil, r)
		if a.Kind == RespPass {
			return "pass"
		}
		return a.Rule
	}
	for _, c := range []struct {
		host string
		cats HostCats
		resp Resp
		want string
	}{
		{"www.casino.example", of("gambling"), exe, "no-exe"},
		{"a.partner.example", of("partner"), exe, "no-exe"},
		{"dl.example", of("uncategorized"), exe, "no-exe"},
		{"plain.example", of("uncategorized"), exe, "pass"},
		{"play.example", of("games"), exe, "pass"},
		{"plain.example", of("uncategorized"), big, "adult-big"},
		{"plain.example", of("uncategorized"), small, "pass"},
		{"play.example", of("games"), big, "pass"},
	} {
		if got := rule(c.host, c.cats, c.resp); got != c.want {
			t.Errorf("response %s %+v: %s want %s", c.host, c.resp, got, c.want)
		}
	}
	names := func(h string, c HostCats) (out []string) {
		for _, r := range rs.DlpFor(h, c, "/", "POST", nil) {
			out = append(out, r.Name)
		}
		return
	}
	for _, c := range []struct {
		host string
		cats HostCats
		want string
	}{
		{"casino.example", of("gambling"), "gamble-cards secrets"},
		{"a.partner.example", of("partner"), ""},
		{"plain.example", of("uncategorized"), "secrets"},
		{"casino.example", HostCats{}, "secrets"},
	} {
		if got := strings.Join(names(c.host, c.cats), " "); got != c.want {
			t.Errorf("dlp %s %+v: %q want %q", c.host, c.cats, got, c.want)
		}
	}
	if ids := p.CategoryIDs(); strings.Join(ids, " ") != "games gambling adult social" {
		t.Error("ptagent must fetch the phases' categories too", ids)
	}
	for _, js := range []string{
		`"response_rules":[{"name":"x","action":"block","status":["5xx"]}]`,
		`"response_rules":[{"name":"x","action":"block","categories":["Bad Id"],"status":["5xx"]}]`,
		`"dlp_rules":[{"name":"x","action":"block","detectors":["secrets"]}]`,
		`"dlp_rules":[{"name":"x","action":"block","categories":["Bad Id"],"detectors":["secrets"]}]`,
	} {
		if _, err := Parse([]byte(`{"default":"allow",` + js + `}`)); err == nil {
			t.Error("accepted", js)
		}
	}
}
