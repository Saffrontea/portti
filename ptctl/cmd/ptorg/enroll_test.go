package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"portti/ptctl/internal/policy"
)

func wgKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func issueFor(t *testing.T, s *server, org, user string) string {
	t.Helper()
	w := call(s.newEnrollment, "POST", "", map[string]string{"org": org, "name": user}, nil)
	if w.Code != 201 {
		t.Fatalf("issue: %d %s", w.Code, w.Body)
	}
	var m map[string]string
	json.Unmarshal(w.Body.Bytes(), &m)
	if m["org_id"] != org {
		t.Fatalf("issue: %v", m)
	}
	return m["code"]
}

func TestEnrollment(t *testing.T) {
	s := testServer(t)
	issue := func() string { return issueFor(t, s, orgA, "alice") }
	if w := call(s.newEnrollment, "POST", "", map[string]string{"org": orgA, "name": "nobody"}, nil); w.Code != 404 {
		t.Errorf("unknown user: %d", w.Code)
	}
	if w := call(s.newEnrollment, "POST", "", map[string]string{"org": "onope0000000", "name": "alice"}, nil); w.Code != 404 {
		t.Errorf("unknown org: %d", w.Code)
	}

	// no gateway key yet: refused (and the code is used up)
	code := issue()
	enroll := func(code, key, org string, hdr map[string]string) *httptest.ResponseRecorder {
		return call(s.enrollDevice, "POST", `{"code":"`+code+`","public_key":"`+key+`","org_id":"`+org+`"}`, nil, hdr)
	}
	if w := enroll(code, wgKey(), "", nil); w.Code != 503 {
		t.Fatalf("no gateway key: %d %s", w.Code, w.Body)
	}
	if w := enroll(code, wgKey(), "", nil); w.Code != 403 {
		t.Fatalf("code reuse: %d", w.Code)
	}
	gwA, gwB := wgKey(), wgKey()
	s.agents["ptgw"] = &agentInfo{ID: "ptgw", Report: &report{WgKeys: map[string]string{orgA: gwA, orgB: gwB}}}

	if w := enroll(issue(), "not-a-key", "", nil); w.Code != 400 {
		t.Errorf("bad key: %d", w.Code)
	}
	if w := enroll("0123456789abcdef0123456789abcdef", wgKey(), "", nil); w.Code != 403 {
		t.Errorf("unknown code: %d", w.Code)
	}
	// a client installed for another org refuses an org's code
	if w := enroll(issue(), wgKey(), orgB, nil); w.Code != 403 || !strings.Contains(w.Body.String(), "another org") {
		t.Errorf("code of another org: %d %s", w.Code, w.Body)
	}

	key := wgKey()
	v0 := s.orgVersion(orgA)
	w := enroll(issue(), key, orgA, nil)
	if w.Code != 200 {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["address"] != "10.2.1.2/24" || out["gateway"] != "10.2.1.1" || out["server_public_key"] != gwA || out["org_id"] != orgA ||
		out["org_name"] != "Acme" || out["endpoint"] != "10.1.0.1:51830" || out["user"] != "alice" || out["dns"] != "10.2.1.1" {
		t.Errorf("response: %v", out)
	}
	o, d := s.pol.DeviceByKey(key)
	if s.orgVersion(orgA) != v0+1 || d == nil || o.ID != orgA || d.IP != "10.2.1.2" || d.User != "alice" {
		t.Fatalf("policy: v%d %+v", s.orgVersion(orgA), d)
	}
	if og := s.pol.OriginOf("10.2.1.2"); og.Channel != "wg:"+key || og.Org.ID != orgA {
		t.Errorf("origin: %+v", og)
	}
	if w := enroll(issue(), key, "", nil); w.Code != 409 {
		t.Errorf("same key twice: %d", w.Code)
	}
	// the other org's alice: her own org's tunnel and key
	w = enroll(issueFor(t, s, orgB, "alice"), wgKey(), "", map[string]string{"Accept": "text/plain"})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ADDRESS=10.2.2.2/24\n") || !strings.Contains(w.Body.String(), "SERVER_PUBLIC_KEY="+gwB+"\n") ||
		!strings.Contains(w.Body.String(), "ORG_ID="+orgB+"\n") || !strings.Contains(w.Body.String(), "ENDPOINT=10.1.0.1:51831\n") {
		t.Errorf("text form: %d\n%s", w.Code, w.Body)
	}
}

func TestConnectorEnrollment(t *testing.T) {
	s := testServer(t)
	s.agents["ptgw"] = &agentInfo{ID: "ptgw", Report: &report{WgKeys: map[string]string{orgA: wgKey()}}}

	issue := func(routes string) (*httptest.ResponseRecorder, string) {
		w := call(s.newConnectorEnrollment, "POST", `{"routes":`+routes+`}`, map[string]string{"org": orgA, "name": "dc1"}, nil)
		var m map[string]any
		json.Unmarshal(w.Body.Bytes(), &m)
		c, _ := m["code"].(string)
		return w, c
	}
	if w, _ := issue(`["10.2.0.0/16"]`); w.Code != 422 {
		t.Errorf("route overlapping the tunnel net: %d %s", w.Code, w.Body)
	}
	if w, _ := issue(`[]`); w.Code != 422 {
		t.Errorf("no routes: %d", w.Code)
	}
	_, code := issue(`["10.4.0.0/24"]`)
	key := wgKey()
	w := call(s.enrollDevice, "POST", `{"code":"`+code+`","public_key":"`+key+`"}`, nil, nil)
	if w.Code != 200 {
		t.Fatalf("enroll: %d %s", w.Code, w.Body)
	}
	var out map[string]any
	json.Unmarshal(w.Body.Bytes(), &out)
	if out["connector"] != "dc1" || out["default_route"] != false || out["allowed_ips"] != "10.2.1.0/24" || out["endpoint"] != "10.0.0.2:51830" {
		t.Errorf("connector answer: %v", out)
	}
	a := s.pol.OrgByID(orgA)
	c := a.Connector("dc1")
	if c == nil || c.WgKey != key || c.Routes[0] != "10.4.0.0/24" || c.IP != "10.2.1.2" {
		t.Fatalf("policy connector: %+v", c)
	}
	if og := s.pol.OriginOf(c.IP); og.Device != nil || og.Channel != "" || og.Connector == nil {
		t.Error("a connector must not carry a user identity")
	}

	// re-enrollment replaces the key (and frees the old address first)
	_, code = issue(`["10.4.0.0/24","10.5.0.0/24"]`)
	key2 := wgKey()
	if w := call(s.enrollDevice, "POST", `{"code":"`+code+`","public_key":"`+key2+`"}`, nil, nil); w.Code != 200 {
		t.Fatalf("re-enroll: %d %s", w.Code, w.Body)
	}
	a = s.pol.OrgByID(orgA)
	if c := a.Connector("dc1"); c.WgKey != key2 || len(c.Routes) != 2 || len(a.Connectors) != 1 || c.IP != "10.2.1.2" {
		t.Errorf("after re-enroll: %+v (%d)", c, len(a.Connectors))
	}
	// a device cannot take a connector's key
	if w := call(s.enrollDevice, "POST", `{"code":"`+issueFor(t, s, orgA, "alice")+`","public_key":"`+key2+`"}`, nil, nil); w.Code != 409 {
		t.Errorf("device with a connector key: %d", w.Code)
	}
}

func TestDeviceConfig(t *testing.T) {
	s := testServer(t)
	if w := call(s.deviceConfig, "GET", "", nil, map[string]string{"X-Portti-Channel": "ip:10.1.0.10"}); w.Code != 403 {
		t.Errorf("bare IP channel: %d", w.Code)
	}
	w := call(s.deviceConfig, "GET", "", nil, map[string]string{"X-Portti-Channel": "wg:" + wgKey()})
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"role": "none"`) {
		t.Errorf("unknown key: %d %s", w.Code, w.Body)
	}
	if w := call(s.postEndpoints, "POST", `{"endpoints":{"k":"10.0.0.4:1"}}`, nil, nil); w.Code != 204 || s.endpoints["k"] != "10.0.0.4:1" {
		t.Errorf("endpoints: %d %v", w.Code, s.endpoints)
	}
	// a path report comes with the pull; junk paths are dropped
	dev := wgKey()
	w = call(s.deviceConfig, "POST", `{"peers":{"C":{"path":"relay","up":true,"last_rx_age":3},"D":{"path":"sideways"}}}`, nil, map[string]string{"X-Portti-Channel": "wg:" + dev})
	if w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	_, paths, reps := s.observed()
	if paths[policy.MappingKey(dev, "C")].Path != "relay" || len(reps[dev].Peers) != 1 {
		t.Errorf("paths %v reports %v", paths, reps)
	}
	if w := call(s.directStatus, "GET", "", map[string]string{"org": orgA}, nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"pairs"`) {
		t.Errorf("status: %d %s", w.Code, w.Body)
	}
}

func TestOrgsAndGroups(t *testing.T) {
	s := testServer(t)
	a := map[string]string{"org": orgA}
	// groups
	if w := call(s.createGroup, "POST", `{"name":"ops","description":"on call","members":["alice"]}`, a, nil); w.Code != 201 {
		t.Fatalf("create group: %d %s", w.Code, w.Body)
	}
	if w := call(s.createGroup, "POST", `{"name":"x","members":["bob"]}`, a, nil); w.Code != 422 {
		t.Errorf("member of no such user: %d", w.Code)
	}
	if u := s.pol.OrgByID(orgA).User("alice"); strings.Join(u.Groups, ",") != "eng,ops" {
		t.Errorf("membership: %v", u.Groups)
	}
	if u := s.pol.OrgByID(orgB).User("alice"); len(u.Groups) != 0 {
		t.Error("the other org's alice joined")
	}
	// an org admin group, used by a rule: rename follows, delete refused
	pol := `{"default":"block","rules":[{"name":"ops-only","action":"allow","hosts":["ops.example"],"groups":["ops"]}],"admins":{"groups":["ops"]}}`
	if w := call(s.putOrgPolicy, "PUT", pol, a, nil); w.Code != 200 {
		t.Fatalf("org policy: %d %s", w.Code, w.Body)
	}
	if w := call(s.putOrgPolicy, "PUT", `{"users":[]}`, a, nil); w.Code != 400 {
		t.Errorf("the directory is not part of the org policy: %d", w.Code)
	}
	if w := call(s.updateGroup, "PUT", `{"name":"sre","members":[]}`, map[string]string{"org": orgA, "name": "ops"}, nil); w.Code != 200 {
		t.Fatalf("rename group: %d %s", w.Code, w.Body)
	}
	o := s.pol.OrgByID(orgA)
	if o.Rules[0].Groups[0] != "sre" || o.Admins.Groups[0] != "sre" || strings.Join(o.User("alice").Groups, ",") != "eng" {
		t.Errorf("after rename: rules %v admins %v alice %v", o.Rules[0].Groups, o.Admins, o.User("alice").Groups)
	}
	if w := call(s.deleteGroup, "DELETE", "", map[string]string{"org": orgA, "name": "sre"}, nil); w.Code != 409 {
		t.Errorf("delete a group in use: %d %s", w.Code, w.Body)
	}
	w := call(s.listGroups, "GET", "", a, nil)
	var gs []groupView
	json.Unmarshal(w.Body.Bytes(), &gs)
	if len(gs) != 2 || gs[1].Name != "sre" || strings.Join(gs[1].UsedBy, ",") != "rule ops-only,admins" || len(gs[1].Members) != 0 {
		t.Errorf("groups: %+v", gs)
	}
	// users: the same name in another org is another user
	if w := call(s.createUser, "POST", `{"name":"bob","groups":["eng"]}`, a, nil); w.Code != 201 {
		t.Fatalf("create user: %d %s", w.Code, w.Body)
	}
	if w := call(s.createUser, "POST", `{"name":"carol","groups":["eng"]}`, map[string]string{"org": orgB}, nil); w.Code != 422 {
		t.Errorf("group of another org: %d %s", w.Code, w.Body)
	}
	if w := call(s.deleteUser, "DELETE", "", map[string]string{"org": orgB, "name": "bob"}, nil); w.Code != 404 {
		t.Errorf("bob is not in orgB: %d", w.Code)
	}
}

func TestPolicyTest(t *testing.T) {
	s := testServer(t)
	r := httptest.NewRequest("GET", "/?host=git.example&user=alice", nil)
	r.SetPathValue("org", orgA)
	w := httptest.NewRecorder()
	s.testOrgPolicy(w, r)
	var m map[string]any
	json.Unmarshal(w.Body.Bytes(), &m)
	if w.Code != 200 || m["org"] != orgA || m["user"] != "alice" || m["rule"] != "default" {
		t.Errorf("org test: %d %v", w.Code, m)
	}
	// another org's user is no user here
	r = httptest.NewRequest("GET", "/?host=git.example&user=bob", nil)
	r.SetPathValue("org", orgB)
	w = httptest.NewRecorder()
	s.testOrgPolicy(w, r)
	if w.Code != 404 {
		t.Errorf("a user of another org: %d", w.Code)
	}
}
