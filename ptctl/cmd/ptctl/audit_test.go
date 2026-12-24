package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/catdb"
)

func TestAuditLog(t *testing.T) {
	s := testServer(t)
	admin, agent := issueTokens(t, s)
	c := client{t, s.routes(sideBoth)}
	c.json("POST", "/api/agents/report", agent, `{"frame_applied":2,"fibs":8}`, 204, nil) // not recorded: a machine's report
	v0 := s.frameVersion()

	var created struct {
		Result struct {
			Org    struct{ ID string }
			Invite struct{ Code string }
		}
	}
	c.json("POST", "/api/orgs", admin, `{"name":"Gamma"}`, 201, &created)
	gamma := created.Result.Org.ID
	c.json("PUT", "/api/orgs/"+orgA, admin, `{"name":"Acme 2"}`, 200, nil)
	c.do("PUT", "/api/orgs/"+orgA, admin, `{"state":"gone"}`) // 422, recorded too
	c.json("PUT", "/api/frame/top", admin, `{"default":"block","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1","connector_host":"10.0.0.2"}}`, 200, nil)
	c.do("GET", "/api/orgs", admin, "") // reads are not recorded
	var inv struct{ Code string }
	c.json("POST", "/api/orgs/"+orgB+"/invite", admin, "", 201, &inv)
	c.json("DELETE", "/api/orgs/"+gamma, admin, "", 200, nil)
	c.do("GET", "/api/orgs", "", "")                        // no token
	c.do("GET", "/api/orgs", "guess-guess-guess-guess", "") // a token nobody has
	c.do("PUT", "/api/frame/top", agent, "{}")              // an agent token, on an operator's endpoint
	c.do("POST", "/api/agents/report", agent, `{"frame_applied":1}`)

	recs, _ := s.audit.List(0, 100, func(*audit.Record) bool { return true })
	got := []string{}
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		v := ""
		if r.Version != nil {
			v = fmt.Sprintf("v%d>v%d %s", r.Version.From, r.Version.To, strings.Join(r.Version.Changed, ","))
		}
		got = append(got, fmt.Sprintf("%s %s %d %s|%s|%s", r.Actor.Kind, r.Action, r.Status, r.Org, r.Refused, v))
	}
	want := []string{
		fmt.Sprintf("token POST /api/orgs 201 ||v%d>v%d orgs[%s] added", v0, v0+1, gamma),
		fmt.Sprintf("token PUT /api/orgs/{org} 200 %s||v%d>v%d orgs[%s].name", orgA, v0+1, v0+2, orgA),
		"token PUT /api/orgs/{org} 422 " + orgA + "||",
		fmt.Sprintf("token PUT /api/frame/top 200 ||v%d>v%d default", v0+2, v0+3),
		"token POST /api/orgs/{org}/invite 201 " + orgB + "||",
		fmt.Sprintf("token DELETE /api/orgs/{org} 200 %s||v%d>v%d orgs[%s] removed", gamma, v0+3, v0+4, gamma),
		"none GET /api/orgs 401 |missing bearer token or session|",
		"unknown GET /api/orgs 403 |token not allowed here|",
		"token PUT /api/frame/top 403 |token not allowed here|",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	at := func(i int) audit.Record { return recs[len(recs)-1-i] }
	js := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	if r := at(0); r.Detail["id"] != gamma || r.Detail["fib"] == nil || r.Detail["invite_expires_at"] == nil {
		t.Errorf("create: %s", js(r))
	}
	if r := at(1); js(r.Detail["name"]) != `{"from":"Acme","to":"Acme 2"}` {
		t.Errorf("rename: %s", js(r))
	}
	if fp := at(7).Actor.TokenSHA384; fp != apitoken.Fingerprint("guess-guess-guess-guess") {
		t.Errorf("unknown token fingerprint: %q", fp)
	}
	raw, _ := os.ReadFile(filepath.Join(s.dataDir, "audit.jsonl"))
	for _, secret := range []string{created.Result.Invite.Code, inv.Code, "guess-guess", agent, admin} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit log holds a secret")
		}
	}
}

func TestCorrectionChanges(t *testing.T) {
	old := []catdb.Correction{{Host: "a.example", Categories: []string{"games"}}, {Host: "b.example", Categories: []string{}}}
	cur := []catdb.Correction{{Host: "a.example", Categories: []string{"gambling"}}, {Host: "c.example", Categories: []string{"news"}}}
	b, _ := json.Marshal(correctionChanges(old, cur))
	if string(b) != `{"a.example":{"from":["games"],"to":["gambling"]},"b.example":{"from":[],"to":null},"c.example":{"from":null,"to":["news"]}}` {
		t.Error(string(b))
	}
	if n := len(capChanges(correctionChanges(nil, cur), 1)); n != 1 {
		t.Error("cap", n)
	}
}
