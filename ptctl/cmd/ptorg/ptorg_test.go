package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptauthc"
	"portti/ptctl/internal/ptq"
)

// do calls a side of the server's mux.
func do(s *server, sd side, method, path, tok, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	r.Header.Set("X-Portti-Agent", "ptgw")
	r.RemoteAddr = "192.0.2.9:1234"
	w := httptest.NewRecorder()
	s.routes(sd).ServeHTTP(w, r)
	return w
}

// adminToken makes alice an admin of orgA and logs her in.
func adminToken(t *testing.T, s *server) string {
	t.Helper()
	if w := call(s.putOrgPolicy, "PUT", `{"default":"allow","admins":{"groups":["eng"]}}`, map[string]string{"org": orgA}, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	w := do(s, sideConsole, "POST", "/api/login", "", `{"org_id":"`+orgA+`","user":"alice","password":"correct horse"}`)
	var res struct{ Token string }
	json.Unmarshal(w.Body.Bytes(), &res)
	if res.Token == "" {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	return res.Token
}

func TestInvitation(t *testing.T) {
	s, fc := testServerCtl(t)
	zs := fakePtauth(t)
	s.ptauth = ptauthc.New(zs.URL, "x")
	// the operator created orgC with an invitation (ptctl keeps its hash)
	const orgC = "occc00000003"
	fc.setFrame(t, func(f *policy.Frame) {
		f.Orgs = append(f.Orgs, policy.OrgFrame{ID: orgC, Name: "Gamma", State: policy.OrgActive, FIB: 3,
			WireGuard: policy.OrgWireGuard{Ifname: "pt3", Net: "10.2.3.0/24", Port: 51832}})
	})
	code := "zinv_0123456789abcdef0123456789abcdef01234567"
	fc.mu.Lock()
	fc.invites[orgC] = invite{SHA384: sha384hex(code), ExpiresAt: time.Now().Add(time.Hour)}
	fc.invites[orgA] = invite{SHA384: sha384hex(code + "A"), ExpiresAt: time.Now().Add(time.Hour)}
	fc.mu.Unlock()
	if err := s.syncFrame(); err != nil {
		t.Fatal(err)
	}
	accept := func(org, code, user, pw string) *httptest.ResponseRecorder {
		return do(s, sideConsole, "POST", "/api/invite/accept", "", fmt.Sprintf(`{"org_id":%q,"code":%q,"user":%q,"password":%q}`, org, code, user, pw))
	}
	if w := accept(orgC, code+"x", "kaori", "a long enough password"); w.Code != 403 {
		t.Errorf("wrong code: %d", w.Code)
	}
	if w := accept(orgA, code, "kaori", "a long enough password"); w.Code != 403 {
		t.Errorf("another org's invitation: %d", w.Code)
	}
	if w := accept(orgC, code, "kaori", "short"); w.Code != 422 {
		t.Errorf("short password: %d", w.Code)
	}
	w := accept(orgC, code, "kaori", "a long enough password")
	if w.Code != 201 {
		t.Fatalf("accept: %d %s", w.Code, w.Body)
	}
	o := s.pol.OrgByID(orgC)
	if u := o.User("kaori"); u == nil || !o.IsAdmin(u) || s.orgVersion(orgC) != 1 {
		t.Fatalf("first admin: %+v", o)
	}
	// she logs in; the invitation is spent (the org has an admin now)
	if w := do(s, sideConsole, "POST", "/api/login", "", `{"org_id":"`+orgC+`","user":"kaori","password":"a long enough password"}`); w.Code != 200 {
		t.Errorf("first admin's login: %d %s", w.Code, w.Body)
	}
	if w := accept(orgC, code, "mallory", "another long password"); w.Code != 403 {
		t.Errorf("an invitation used twice: %d", w.Code)
	}
	// an org with admins refuses its own (valid) invitation as well
	if w := call(s.putOrgPolicy, "PUT", `{"default":"allow","admins":{"groups":["eng"]}}`, map[string]string{"org": orgA}, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := accept(orgA, code+"A", "eve", "another long password"); w.Code != 403 || s.pol.OrgByID(orgA).User("eve") != nil {
		t.Errorf("invitation into an org with an admin: %d", w.Code)
	}
	recs, _ := s.orgs[orgC].audit.List(0, 100, func(*audit.Record) bool { return true })
	if len(recs) != 3 || recs[2].Action != "POST /api/invite/accept" || recs[2].Status != 201 || recs[2].Actor.Name != "kaori" ||
		recs[1].Action != "POST /api/login" || recs[0].Status != 403 || recs[0].Actor.Login != "mallory" {
		t.Errorf("org audit: %+v", recs)
	}
	raw, _ := os.ReadFile(filepath.Join(s.orgs[orgC].dir, "audit.jsonl"))
	if strings.Contains(string(raw), code) || strings.Contains(string(raw), "long enough") {
		t.Error("the audit log holds a secret")
	}
}

func TestGatewaySide(t *testing.T) {
	s := testServer(t)
	agent := issueAgent(t, s)
	// the org admins' endpoints are not on the gateway side, nor the gateway's on the console side
	if w := do(s, sideGateway, "GET", "/api/orgs/"+orgA+"/users", agent, ""); w.Code != 404 {
		t.Errorf("console endpoint on the gateway side: %d", w.Code)
	}
	if w := do(s, sideConsole, "GET", "/api/contents", agent, ""); w.Code != 404 {
		t.Errorf("gateway endpoint on the console side: %d", w.Code)
	}
	if w := do(s, sideGateway, "GET", "/api/contents", "", ""); w.Code != 401 {
		t.Errorf("no token: %d", w.Code)
	}
	w := do(s, sideGateway, "GET", "/api/contents", agent, "")
	var got struct{ Orgs map[string]*policy.Contents }
	json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != 200 || len(got.Orgs) != 2 || got.Orgs[orgA].Users[0].Name != "alice" {
		t.Fatalf("contents: %d %s", w.Code, w.Body)
	}
	tag := w.Header().Get("ETag")
	r := httptest.NewRequest("GET", "/api/contents", nil)
	r.Header.Set("Authorization", "Bearer "+agent)
	r.Header.Set("If-None-Match", tag)
	w = httptest.NewRecorder()
	s.routes(sideGateway).ServeHTTP(w, r)
	if w.Code != 304 {
		t.Errorf("unchanged: %d", w.Code)
	}
	// the report: an org sees its own rejection, without other orgs' ids
	rep := fmt.Sprintf(`{"frame_applied":5,"generation":3,"fw_generation":3,"fw_error":"x","frame_error":"y","contents_error":"z","catdb":"0123456789abcdef","orgs":{%q:1,%q:1},"rejected":[{"org":%q,"version":2,"kept":1,"error":"device 10.2.1.9 is inside org %s's tunnel net"}],
		"wg_public_keys":{%q:"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`, orgA, orgB, orgA, orgB, orgA)
	if w := do(s, sideGateway, "POST", "/api/agents/report", agent, rep); w.Code != 204 {
		t.Fatal(w.Code, w.Body)
	}
	tok := adminTokenWithPtauth(t, s)
	w = do(s, sideConsole, "GET", "/api/orgs/"+orgA, tok, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "conflicts with another org") || strings.Contains(w.Body.String(), orgB) || strings.Contains(w.Body.String(), "10.2.1.9") {
		t.Errorf("org view: %s", w.Body)
	}
	if s.gatewayKey(orgA) == "" {
		t.Error("gateway key from the report")
	}
}

func adminTokenWithPtauth(t *testing.T, s *server) string {
	zs := fakePtauth(t)
	s.ptauth = ptauthc.New(zs.URL, "x")
	return adminToken(t, s)
}

func TestFrameChanges(t *testing.T) {
	s, fc := testServerCtl(t)
	tok := adminTokenWithPtauth(t, s)
	// suspended: readable, not changeable
	fc.setFrame(t, func(f *policy.Frame) { f.OrgByID(orgA).State = policy.OrgSuspended })
	if err := s.syncFrame(); err != nil {
		t.Fatal(err)
	}
	if w := do(s, sideConsole, "GET", "/api/orgs/"+orgA+"/users", tok, ""); w.Code != 200 {
		t.Errorf("read a suspended org: %d", w.Code)
	}
	if w := do(s, sideConsole, "POST", "/api/orgs/"+orgA+"/groups", tok, `{"name":"x"}`); w.Code != 409 {
		t.Errorf("change a suspended org: %d %s", w.Code, w.Body)
	}
	// deleted: its contents and users go, its audit log is kept aside
	dir := s.orgs[orgA].dir
	fc.setFrame(t, func(f *policy.Frame) { f.Orgs = f.Orgs[1:] })
	if err := s.syncFrame(); err != nil {
		t.Fatal(err)
	}
	if s.orgs[orgA] != nil || s.pol.OrgByID(orgA) != nil {
		t.Error("deleted org kept")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("its store: %v", err)
	}
	kept, _ := filepath.Glob(filepath.Join(s.dataDir, "deleted", orgA+"-*.audit.jsonl"))
	if len(kept) != 1 {
		t.Errorf("audit kept: %v", kept)
	}
	if w := do(s, sideConsole, "GET", "/api/orgs/"+orgA+"/users", tok, ""); w.Code != 403 {
		t.Errorf("a deleted org's admin: %d", w.Code)
	}
	// ptauth forgets its users (asynchronously)
	deadline := time.Now().Add(2 * time.Second)
	for {
		w := do(s, sideConsole, "POST", "/api/login", "", `{"user":"alice@acme.example","password":"correct horse"}`)
		if w.Code == 401 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("login after the org was deleted: %d", w.Code)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestSupport(t *testing.T) {
	s := testServer(t)
	tok := adminTokenWithPtauth(t, s)
	c := func(method, path, tok, body string) *httptest.ResponseRecorder {
		return do(s, sideConsole, method, path, tok, body)
	}
	if w := c("POST", "/api/orgs/"+orgA+"/support", tok, `{"operator":"ops: kaori, ticket 42","hours":48}`); w.Code != 422 {
		t.Errorf("more than a day: %d", w.Code)
	}
	w := c("POST", "/api/orgs/"+orgA+"/support", tok, `{"operator":"ops: kaori, ticket 42","hours":2}`)
	var g struct {
		Grant supportGrant
		Token string
	}
	json.Unmarshal(w.Body.Bytes(), &g)
	if w.Code != 201 || !strings.HasPrefix(g.Token, "zsup_") || g.Grant.SHA384 != "" {
		t.Fatalf("grant: %d %s", w.Code, w.Body)
	}
	sup := g.Token
	if w := c("GET", "/api/orgs/"+orgA+"/users", sup, ""); w.Code != 200 {
		t.Errorf("support reads: %d", w.Code)
	}
	if w := c("GET", "/api/orgs/"+orgA+"/logs?type=access", sup, ""); w.Code != 503 { // no ptquery here; let through
		t.Errorf("support reads logs: %d", w.Code)
	}
	for _, x := range []struct{ method, path, body string }{
		{"POST", "/api/orgs/" + orgA + "/groups", `{"name":"x"}`},
		{"PUT", "/api/orgs/" + orgA + "/users/alice/password", `{"password":"x"}`},
		{"POST", "/api/orgs/" + orgA + "/users/alice/enroll", ``},
		{"GET", "/api/orgs/" + orgA + "/support", ``}, // nor see or make grants
		{"POST", "/api/orgs/" + orgA + "/support", `{"operator":"me","hours":1}`},
	} {
		if w := c(x.method, x.path, sup, x.body); w.Code != 403 {
			t.Errorf("support %s %s: %d", x.method, x.path, w.Code)
		}
	}
	if w := c("GET", "/api/orgs/"+orgB+"/users", sup, ""); w.Code != 403 {
		t.Errorf("support in another org: %d", w.Code)
	}
	// the org sees the grant and every read under it; revoking ends it
	w = c("GET", "/api/orgs/"+orgA+"/support", tok, "")
	if !strings.Contains(w.Body.String(), "ticket 42") || strings.Contains(w.Body.String(), sup) {
		t.Errorf("list: %s", w.Body)
	}
	if w := c("DELETE", "/api/orgs/"+orgA+"/support/"+g.Grant.ID, tok, ""); w.Code != 204 {
		t.Fatalf("revoke: %d", w.Code)
	}
	if w := c("GET", "/api/orgs/"+orgA+"/users", sup, ""); w.Code != 403 {
		t.Errorf("after revoke: %d", w.Code)
	}
	recs, _ := s.orgs[orgA].audit.List(0, 100, func(*audit.Record) bool { return true })
	var kinds []string
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		kinds = append(kinds, fmt.Sprintf("%s %s %d", r.Actor.Kind, r.Action, r.Status))
	}
	want := []string{
		"org_admin POST /api/orgs/{org}/support 422",
		"org_admin POST /api/orgs/{org}/support 201",
		"support GET /api/orgs/{org}/users 0",
		"support GET /api/orgs/{org}/logs 0",
		"support POST /api/orgs/{org}/groups 403",
		"support PUT /api/orgs/{org}/users/{name}/password 403",
		"support POST /api/orgs/{org}/users/{name}/enroll 403",
		"support GET /api/orgs/{org}/support 403",
		"support POST /api/orgs/{org}/support 403",
		"org_admin DELETE /api/orgs/{org}/support/{id} 204",
		"unknown GET /api/orgs/{org}/users 403",
	}
	// (the first records are the policy change that made alice an admin)
	if got := strings.Join(kinds[len(kinds)-len(want):], "\n"); got != strings.Join(want, "\n") {
		t.Errorf("audit:\n%s\nwant\n%s", got, strings.Join(want, "\n"))
	}
	raw, _ := os.ReadFile(filepath.Join(s.orgs[orgA].dir, "audit.jsonl"))
	if strings.Contains(string(raw), sup) {
		t.Error("the audit log holds the grant token")
	}
	// grants survive a restart of ptorg (only their hashes are stored)
	b, _ := os.ReadFile(supportPath(s.orgs[orgA].dir))
	if strings.Contains(string(b), sup) {
		t.Error("the grant token is stored")
	}
}

func TestOrgLogs(t *testing.T) {
	s := testServer(t)
	tok := adminTokenWithPtauth(t, s)
	var asked ptq.Request
	zs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&asked)
		rows := []string{`{"type":"access","kind":"request","ts_ms":2,"org":"` + orgA + `","user":"alice","client_addr":"10.2.1.2","host":"a.example","path":"/x",
			"decision":"allow","status":502,"bytes_up":1,"bytes_down":2,"client":{"user_id":"u000000000001","method":"GET","key_shares":[4588]},
			"proxy":{"rule":"default","tls":"inspected","message":"internal detail: 10.0.0.3 said no"},"origin":{"connect":"dns","conn":"u-1"}}`,
			`{"type":"access","kind":"conn","ts_ms":1,"org":"` + orgA + `"}`}
		w.Write([]byte(`{"rows":[` + strings.Join(rows, ",") + `],"truncated":false}`))
	}))
	defer zs.Close()
	s.ptquery = ptq.New(zs.URL, "ptq", nil)
	w := do(s, sideConsole, "GET", "/api/orgs/"+orgA+"/logs?q=a.ex&decision=allow", tok, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if asked.Org != orgA || !strings.Contains(asked.SQL, "decision = $1") || asked.Params[0] != "allow" {
		t.Errorf("query: %+v", asked)
	}
	body := w.Body.String()
	for _, hidden := range []string{"internal detail", "10.0.0.3", "key_shares", "4588", "u-1", `"conn"`} {
		if strings.Contains(body, hidden) {
			t.Errorf("the org view shows %q: %s", hidden, body)
		}
	}
	if !strings.Contains(body, `"problem": "name did not resolve"`) || !strings.Contains(body, `"inspected": true`) || !strings.Contains(body, `"device": "10.2.1.2"`) {
		t.Errorf("view: %s", body)
	}
	for _, bad := range []string{"type=events", "decision=drop", "from_ms=0&to_ms=999999999999", "limit=1000"} {
		if w := do(s, sideConsole, "GET", "/api/orgs/"+orgA+"/logs?"+bad, tok, ""); w.Code != 400 {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
}

// An org's change right after the operator's: checked against the new frame.
func TestFreshFrame(t *testing.T) {
	s, fc := testServerCtl(t)
	// the operator turns on the relay (ptorg has not polled yet)
	fc.setFrame(t, func(f *policy.Frame) { f.WireGuard.Relay = "10.0.0.2:41000" })
	body := `{"default":"allow","private_apps":[{"name":"files","addrs":["10.4.0.20"],"ports":[445],"connector":"dc","mode":"direct","relay":"encrypted"}]}`
	// (no connector dc in this org: first add it the way enrollment would)
	s.mu.Lock()
	c := s.orgs[orgA].contents.Clone()
	c.Version++
	c.Connectors = []policy.Connector{{Name: "dc", IP: "10.2.1.3", WgKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=", Routes: []string{"10.4.0.0/24"}}}
	err := s.storeOrg(orgA, c)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if w := call(s.putOrgPolicy, "PUT", body, map[string]string{"org": orgA}, nil); w.Code != 200 {
		t.Errorf("a change needing the operator's new setting: %d %s", w.Code, w.Body)
	}
}

func TestSiteLinks(t *testing.T) {
	s := testServer(t)
	s.agents["ptgw"] = &agentInfo{ID: "ptgw", Report: &report{WgKeys: map[string]string{orgA: wgKey(), orgB: wgKey()}}}
	issue := func(org, name, sources string) (int, string) {
		w := call(s.newSiteEnrollment, "POST", `{"sources":`+sources+`}`, map[string]string{"org": org, "name": name}, nil)
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		c, _ := m["code"].(string)
		return w.Code, c
	}
	for _, bad := range []string{`["10.2.0.0/24"]`, `[]`, `["nope"]`, `["10.2.1.0/25"]`} {
		if st, _ := issue(orgA, "branch", bad); st != 422 && st != 400 {
			t.Errorf("sources %s: %d", bad, st)
		}
	}
	st, code := issue(orgA, "branch", `["10.5.1.0/24"]`)
	if st != 201 {
		t.Fatalf("issue: %d", st)
	}
	key := wgKey()
	w := call(s.enrollDevice, "POST", `{"code":"`+code+`","public_key":"`+key+`"}`, nil, map[string]string{"Accept": "text/plain"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "SITE=branch\n") || !strings.Contains(w.Body.String(), "SOURCES=10.5.1.0/24\n") ||
		!strings.Contains(w.Body.String(), "ENDPOINT=10.0.0.2:51830\n") || !strings.Contains(w.Body.String(), "ALLOWED_IPS=0.0.0.0/0\n") {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	if og := s.pol.OriginOf("10.5.1.20"); og.Org == nil || og.Org.ID != orgA || og.Site == nil {
		t.Errorf("origin: %+v", og)
	}
	// the other org cannot claim those networks, even partly, and is not told whose they are
	w = call(s.newSiteEnrollment, "POST", `{"sources":["10.5.1.128/25"]}`, map[string]string{"org": orgB, "name": "steal"}, nil)
	if w.Code != 422 || strings.Contains(w.Body.String(), orgA) || strings.Contains(w.Body.String(), "branch") || strings.Contains(w.Body.String(), "10.5.1.0/24") {
		t.Errorf("another org's site networks: %d %s", w.Code, w.Body)
	}
	// listed as the org's, in its contents (the frame holds none of it)
	w = call(s.listSites, "GET", "", map[string]string{"org": orgA}, nil)
	if !strings.Contains(w.Body.String(), `"operator": false`) || !strings.Contains(w.Body.String(), key) {
		t.Errorf("list: %s", w.Body)
	}
	if c := s.orgs[orgA].contents; len(c.Sites) != 1 || c.Sites[0].WgKey != key {
		t.Errorf("contents: %+v", c.Sites)
	}
	// its key is taken
	if st, code := issue(orgA, "branch2", `["10.5.2.0/24"]`); st == 201 {
		if w := call(s.enrollDevice, "POST", `{"code":"`+code+`","public_key":"`+key+`"}`, nil, nil); w.Code != 409 {
			t.Errorf("a site's key again: %d", w.Code)
		}
	}
	if w := call(s.deleteSite, "DELETE", "", map[string]string{"org": orgA, "name": "branch"}, nil); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if og := s.pol.OriginOf("10.5.1.20"); og.Org != nil {
		t.Errorf("after delete: %+v", og)
	}
}
