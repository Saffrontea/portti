package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"portti/ptctl/internal/policy"
)

const (
	orgA = "oaaa00000001"
	orgB = "obbb00000002"
)

// issueTokens issues an admin and an agent token, as the host would.
func issueTokens(t *testing.T, s *server) (admin, agent string) {
	t.Helper()
	now := time.Now()
	_, admin, err := s.tokens.Create("test admin", tokenAdmin, "host", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err = s.tokens.Create("test gateway", tokenAgent, "host", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	return admin, agent
}

// testServer: a control plane with two orgs, both with a tunnel.
func testServer(t *testing.T) *server {
	t.Helper()
	s := &server{dataDir: t.TempDir(), agents: map[string]*agentInfo{}}
	if err := s.init(); err != nil {
		t.Fatal(err)
	}
	f, err := policy.ParseFrame([]byte(`{"version":2,"default":"allow","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1","connector_host":"10.0.0.2"},"orgs":[
		{"id":"` + orgA + `","name":"Acme","login_domain":"acme.example","state":"active","fib":1,
		 "wireguard":{"ifname":"pt1","net":"10.2.1.0/24","port":51830,"dns":"10.2.1.1"}},
		{"id":"` + orgB + `","name":"Beta","state":"active","fib":2,
		 "wireguard":{"ifname":"pt2","net":"10.2.2.0/24","port":51831}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	err = s.storeFrame(f)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// client calls the server's mux of one side with a token.
type client struct {
	t   *testing.T
	mux *http.ServeMux
}

func (c client) do(method, path, tok, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	r.Header.Set("X-Portti-Agent", "ptgw")
	r.RemoteAddr = "192.0.2.7:5555"
	w := httptest.NewRecorder()
	c.mux.ServeHTTP(w, r)
	return w
}

// json decodes a call's answer, which must have status want.
func (c client) json(method, path, tok, body string, want int, v any) {
	c.t.Helper()
	w := c.do(method, path, tok, body)
	if w.Code != want {
		c.t.Fatalf("%s %s: %d %s, want %d", method, path, w.Code, w.Body, want)
	}
	if v != nil {
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			c.t.Fatal(err)
		}
	}
}

func TestListenerSides(t *testing.T) {
	s := testServer(t)
	adm, agt := issueTokens(t, s)
	_, orgplane, _ := s.tokens.Create("ptorg", tokenOrgPlane, "host", nil, time.Now())
	cases := []struct {
		sd           side
		method, path string
		tok          string
		want         int
	}{
		{sideAgent, "GET", "/api/frame", agt, 200},
		{sideAgent, "GET", "/api/frame", orgplane, 200},
		{sideAgent, "GET", "/api/frame", adm, 403}, // operators use the admin side
		{sideAdmin, "GET", "/api/frame", agt, 403}, // agent token is not accepted on the admin side
		{sideAdmin, "GET", "/api/frame", adm, 200},
		{sideAgent, "GET", "/api/invites", orgplane, 200},
		{sideAgent, "GET", "/api/invites", agt, 403},
		{sideAgent, "POST", "/api/agents/report", orgplane, 403},
		{sideAgent, "POST", "/api/ca/intermediate", orgplane, 403},
		{sideAgent, "GET", "/api/categories/db", orgplane, 403},
		{sideAgent, "GET", "/api/logs", adm, 404}, // logs are read on the admin side only
		{sideAdmin, "POST", "/api/query", agt, 403},
		{sideAdmin, "POST", "/api/query", orgplane, 403},
		{sideAdmin, "POST", "/api/query", adm, 503}, // no ptquery configured in this test
		{sideAgent, "GET", "/", "", 404},            // no UI on the agent side
		{sideAdmin, "GET", "/api/orgs", adm, 200},
		{sideAdmin, "GET", "/api/orgs", orgplane, 403},
		{sideAdmin, "POST", "/api/orgs", "", 401},
		// the org plane's endpoints are not ptctl's
		{sideAdmin, "GET", "/api/orgs/" + orgA + "/users", adm, 404},
		{sideAdmin, "PUT", "/api/orgs/" + orgA + "/policy", adm, 404},
		{sideAgent, "POST", "/api/login", "", 404}, // operators log in on the admin side only
		{sideAgent, "POST", "/api/enroll", "", 404},
		{sideAgent, "GET", "/api/device-config", agt, 404},
		{sideAgent, "GET", "/api/ca/root.pem", "", 200},
		{sideAdmin, "GET", "/api/ca/root.pem", "", 200},
		{sideBoth, "GET", "/api/frame", agt, 200},
		{sideBoth, "GET", "/api/frame", adm, 200},
		{sideBoth, "GET", "/", "", 200},
	}
	for _, c := range cases {
		if got := (client{t, s.routes(c.sd)}).do(c.method, c.path, c.tok, "").Code; got != c.want {
			t.Errorf("side %d %s %s: %d, want %d", c.sd, c.method, c.path, got, c.want)
		}
	}
}

func TestOrgLifecycle(t *testing.T) {
	s := testServer(t)
	adm, agt := issueTokens(t, s)
	c := client{t, s.routes(sideBoth)}
	if w := c.do("POST", "/api/orgs", adm, `{"name":"Early"}`); w.Code != 503 {
		t.Errorf("before any gateway reported its capacity: %d", w.Code)
	}
	// the gateway holds FIBs 1..4: orgA and orgB have 1 and 2
	c.json("POST", "/api/agents/report", agt, `{"frame_applied":2,"fibs":5}`, 204, nil)

	// create: everything allocated, nothing typed
	var created struct {
		Result struct {
			Org    policy.OrgFrame `json:"org"`
			Invite struct {
				Code      string    `json:"code"`
				ExpiresAt time.Time `json:"expires_at"`
			} `json:"invite"`
		} `json:"result"`
		FrameVersion uint64 `json:"frame_version"`
	}
	c.json("POST", "/api/orgs", adm, `{"name":"Gamma","login_domain":"gamma.example"}`, 201, &created)
	o := created.Result.Org
	if o.FIB != 3 || o.WireGuard.Ifname != "pt3" || o.WireGuard.Net != "10.2.0.0/24" || o.WireGuard.Port != 51832 ||
		o.WireGuard.DNS != "10.2.0.1" || o.State != policy.OrgActive || created.FrameVersion != 3 {
		t.Errorf("allocations: %+v v%d", o, created.FrameVersion)
	}
	code := created.Result.Invite.Code
	if !strings.HasPrefix(code, "zinv_") || time.Until(created.Result.Invite.ExpiresAt) < 6*24*time.Hour {
		t.Errorf("invite: %+v", created.Result.Invite)
	}
	// allocations are not accepted from anyone
	if w := c.do("POST", "/api/orgs", adm, `{"name":"x","fib":7}`); w.Code != 400 {
		t.Errorf("create with a fib: %d", w.Code)
	}
	if w := c.do("PUT", "/api/orgs/"+o.ID, adm, `{"fib":7}`); w.Code != 400 {
		t.Errorf("update a fib: %d", w.Code)
	}
	if w := c.do("PUT", "/api/orgs/"+o.ID, adm, `{"wireguard":{"net":"10.9.0.0/24"}}`); w.Code != 400 {
		t.Errorf("update a tunnel: %d", w.Code)
	}

	// ptorg sees the invitation's hash, never the code
	_, orgplane, _ := s.tokens.Create("ptorg", tokenOrgPlane, "host", nil, time.Now())
	w := c.do("GET", "/api/invites", orgplane, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), inviteKey(code)) || strings.Contains(w.Body.String(), code) {
		t.Errorf("invites: %s", w.Body)
	}
	// another invitation replaces it
	var again struct{ Code string }
	c.json("POST", "/api/orgs/"+o.ID+"/invite", adm, "", 201, &again)
	if w := c.do("GET", "/api/invites", orgplane, ""); strings.Contains(w.Body.String(), inviteKey(code)) || !strings.Contains(w.Body.String(), inviteKey(again.Code)) {
		t.Errorf("reissued invite: %s", w.Body)
	}

	// suspend, rename; a bad state is refused
	c.json("PUT", "/api/orgs/"+o.ID, adm, `{"state":"suspended","name":"Gamma Inc"}`, 200, nil)
	if w := c.do("PUT", "/api/orgs/"+o.ID, adm, `{"state":"paused"}`); w.Code != 422 {
		t.Errorf("bad state: %d", w.Code)
	}
	var f policy.Frame
	c.json("GET", "/api/frame", agt, "", 200, &f)
	if g := f.OrgByID(o.ID); g == nil || g.State != policy.OrgSuspended || g.Name != "Gamma Inc" || g.FIB != 3 {
		t.Errorf("frame: %+v", g)
	}
	// another org takes the next free slots; a deleted org's are free again
	c.json("DELETE", "/api/orgs/"+o.ID, adm, "", 200, nil)
	if w := c.do("GET", "/api/invites", orgplane, ""); strings.Contains(w.Body.String(), o.ID) {
		t.Errorf("a deleted org's invitation: %s", w.Body)
	}
	c.json("POST", "/api/orgs", adm, `{"name":"Delta"}`, 201, &created)
	if d := created.Result.Org; d.FIB != 3 || d.WireGuard.Ifname != "pt3" || d.ID == o.ID {
		t.Errorf("reused slots: %+v", d)
	}
	if w := c.do("POST", "/api/orgs", adm, `{"name":"Epsilon","login_domain":"acme.example"}`); w.Code != 422 {
		t.Errorf("a login domain in use: %d", w.Code)
	}
	c.json("POST", "/api/orgs", adm, `{"name":"Zeta"}`, 201, nil) // fib 4, the last
	w = c.do("POST", "/api/orgs", adm, `{"name":"Eta"}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "net.fibs=5") {
		t.Errorf("full: %d %s", w.Code, w.Body)
	}
	var orgs []orgView
	c.json("GET", "/api/orgs", adm, "", 200, &orgs)
	if len(orgs) != 4 {
		t.Errorf("a refused create left an org behind: %d", len(orgs))
	}
}

func TestTopLevel(t *testing.T) {
	s := testServer(t)
	adm, _ := issueTokens(t, s)
	c := client{t, s.routes(sideAdmin)}
	if w := c.do("PUT", "/api/frame/top", adm, `{"default":"block","orgs":[]}`); w.Code != 422 {
		t.Errorf("orgs in the top level: %d", w.Code)
	}
	if w := c.do("PUT", "/api/frame/top", adm, `{"default":"block","users":[]}`); w.Code != 400 {
		t.Errorf("an org's keys in the top level: %d", w.Code)
	}
	c.json("PUT", "/api/frame/top", adm, `{"default":"block","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1"},
		"rules":[{"name":"docs","action":"allow","hosts":["docs.example"]}]}`, 200, nil)
	var f policy.Frame
	c.json("GET", "/api/frame", adm, "", 200, &f)
	if f.Default != policy.Block || len(f.Rules) != 1 || len(f.Orgs) != 2 || !f.RequireAuth {
		t.Errorf("top level: %+v", f)
	}
	r := httptest.NewRequest("PUT", "/api/frame/top", strings.NewReader(`{"default":"allow"}`))
	r.Header.Set("Authorization", "Bearer "+adm)
	r.Header.Set("If-Match", `"1"`)
	w := httptest.NewRecorder()
	c.mux.ServeHTTP(w, r)
	if w.Code != 412 {
		t.Errorf("stale If-Match: %d", w.Code)
	}
	var res map[string]any
	c.json("GET", "/api/frame/test?host=docs.example", adm, "", 200, &res)
	if res["action"] != "auth" { // require_auth: traffic of no org logs in first
		t.Errorf("test: %v", res)
	}
}

func TestAgentReport(t *testing.T) {
	s := testServer(t)
	adm, agt := issueTokens(t, s)
	c := client{t, s.routes(sideBoth)}
	if w := c.do("POST", "/api/agents/report", agt, `{"frame_applied":2,"generation":9,"orgs":{"`+orgA+`":4,"`+orgB+`":0},
		"rejected":[{"org":"`+orgB+`","version":3,"kept":0,"error":"device 10.2.2.9: user bob of org B"}],
		"wg_public_keys":{"`+orgA+`":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`); w.Code != 204 {
		t.Fatal(w.Code, w.Body)
	}
	w := c.do("GET", "/api/agents", adm, "")
	if !strings.Contains(w.Body.String(), `"in_sync": true`) || strings.Contains(w.Body.String(), "bob") {
		t.Errorf("agents (an org's rejection reason is the org's): %s", w.Body)
	}
	var orgs []orgView
	c.json("GET", "/api/orgs", adm, "", 200, &orgs)
	if orgs[0].Applied["ptgw"].Version != 4 || orgs[1].Applied["ptgw"].Rejected != 3 || orgs[1].Applied["ptgw"].Version != 0 {
		t.Errorf("applied: %+v", orgs)
	}
	if orgs[0].Endpoint != "10.1.0.1:51830" {
		t.Errorf("endpoint: %q", orgs[0].Endpoint)
	}
}
