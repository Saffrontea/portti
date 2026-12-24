package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/auth"
)

func TestAPI(t *testing.T) {
	dir := t.TempDir()
	sk, err := loadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := loadOrCreateKey(filepath.Join(dir, "signing.key")); !again.Equal(sk) {
		t.Fatal("signing key not persisted")
	}
	st, _ := auth.OpenStore(filepath.Join(dir, "store.json"))
	s := &server{}
	if s.tokens, err = apitoken.Open(filepath.Join(dir, "tokens.json"), roles...); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, admin, _ := s.tokens.Create("ptctl", roleAdmin, "host", nil, now)
	_, org, _ := s.tokens.Create("ptorg", roleOrg, "host", nil, now)
	_, gw, _ := s.tokens.Create("ptgw", roleGateway, "host", nil, now)
	s.svc = auth.NewService(st, auth.NewSigner(sk), auth.NewPassword(st, 1000), &auth.Token{Store: st})
	ts := httptest.NewServer(s.routes())
	defer ts.Close()

	call := func(method, path, tok, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	if c, _ := call("PUT", "/v1/admin/users/alice/password", gw, `{"password":"correct horse"}`); c != 403 {
		t.Fatalf("gateway token on admin API: %d", c)
	}
	if c, _ := call("PUT", "/v1/admin/users/alice/password", org, `{"password":"short"}`); c != 422 {
		t.Fatalf("short password: %d", c)
	}
	if c, _ := call("PUT", "/v1/admin/users/alice/password", org, `{"password":"correct horse"}`); c != 204 {
		t.Fatalf("set password: %d", c)
	}
	// alice is an org user now: the operator plane's token cannot touch her
	for _, x := range []struct{ method, path, body string }{
		{"PUT", "/v1/admin/users/alice/password", `{"password":"another horse"}`},
		{"POST", "/v1/admin/users/alice/token", ``},
		{"POST", "/v1/admin/users/alice/revoke", ``},
		{"DELETE", "/v1/admin/users/alice", ``},
	} {
		if c, _ := call(x.method, x.path, admin, x.body); c != 403 {
			t.Errorf("admin token on an org user: %s %s: %d", x.method, x.path, c)
		}
	}
	// an operator (the admin token's kind): not for ptorg, nor for the gateways
	if c, _ := call("PUT", "/v1/admin/users/kaori/password", admin, `{"password":"operator horse"}`); c != 204 {
		t.Fatalf("operator password: %d", c)
	}
	if c, _ := call("PUT", "/v1/admin/users/kaori/password", org, `{"password":"org horse!!"}`); c != 403 {
		t.Errorf("org token on an operator: %d", c)
	}
	if c, _ := call("POST", "/v1/login", gw, `{"method":"password","user":"kaori","secret":"operator horse","channel":"ip:10.1.0.10"}`); c != 401 {
		t.Errorf("gateway login of an operator: %d", c)
	}
	if c, _ := call("POST", "/v1/console/token", org, `{"grant_type":"password","user":"kaori","password":"operator horse","source":"t"}`); c != 401 {
		t.Errorf("org console login of an operator: %d", c)
	}
	if c, _ := call("POST", "/v1/console/token", admin, `{"grant_type":"password","user":"kaori","password":"operator horse","source":"t"}`); c != 200 {
		t.Errorf("operator console login: %d", c)
	}
	if c, _ := call("POST", "/v1/console/token", admin, `{"grant_type":"password","user":"alice","password":"correct horse","source":"t"}`); c != 401 {
		t.Errorf("operator console login of an org user: %d", c)
	}
	c, cm := call("POST", "/v1/console/token", org, `{"grant_type":"password","user":"alice","password":"correct horse","source":"t"}`)
	if c != 200 {
		t.Fatalf("org console login: %d", c)
	}
	if c, _ := call("POST", "/v1/console/token", admin, `{"grant_type":"refresh_token","refresh_token":"`+cm["refresh_token"].(string)+`"}`); c != 401 {
		t.Errorf("an org session refreshed by the operator plane: %d", c)
	}
	if c, um := call("GET", "/v1/admin/users", admin, ""); c != 200 || len(um["users"].([]any)) != 1 {
		t.Errorf("operator plane lists operators only: %v", um)
	}
	if c, _ := call("DELETE", "/v1/admin/users/kaori", admin, ""); c != 204 {
		t.Fatalf("delete operator: %d", c)
	}
	if c, _ := call("GET", "/v1/admin/tokens", org, ""); c != 403 {
		t.Errorf("org token on ptauth's token API: %d", c)
	}
	if c, _ := call("POST", "/v1/login", admin, `{"method":"password","user":"alice","secret":"correct horse","channel":"ip:10.1.0.10"}`); c != 403 {
		t.Fatalf("admin token on gateway API: %d", c)
	}
	if c, _ := call("POST", "/v1/login", gw, `{"method":"password","user":"alice","secret":"nope","channel":"ip:10.1.0.10"}`); c != 401 {
		t.Fatalf("bad password: %d", c)
	}
	if c, _ := call("POST", "/v1/login", gw, `{"method":"password","user":"alice","secret":"x","channel":"ip:10.1.0.10","extra":1}`); c != 400 {
		t.Fatalf("unknown field: %d", c)
	}
	c, m := call("POST", "/v1/login", gw, `{"method":"password","user":"alice","secret":"correct horse","channel":"ip:10.1.0.10","refresh":true}`)
	if c != 200 || m["refresh_token"] == nil {
		t.Fatalf("login: %d %v", c, m)
	}

	// verify with the published key only, as ptproxy will
	_, km := call("GET", "/v1/keys", "", "")
	k := km["keys"].([]any)[0].(map[string]any)
	x, _ := base64.RawURLEncoding.DecodeString(k["x"].(string))
	claims, err := auth.Verify(m["access_token"].(string), map[string]ed25519.PublicKey{k["kid"].(string): x}, time.Now())
	if err != nil || claims.Sub != "alice" {
		t.Fatalf("verify via JWK: %v", err)
	}

	c, m2 := call("POST", "/v1/refresh", gw, `{"refresh_token":"`+m["refresh_token"].(string)+`","channel":"ip:10.1.0.10"}`)
	if c != 200 || m2["refresh_token"] == m["refresh_token"] {
		t.Fatalf("refresh: %d %v", c, m2)
	}
	if c, _ := call("POST", "/v1/logout", gw, `{"refresh_token":"`+m2["refresh_token"].(string)+`"}`); c != 204 {
		t.Fatalf("logout: %d", c)
	}
	if c, _ := call("POST", "/v1/refresh", gw, `{"refresh_token":"`+m2["refresh_token"].(string)+`","channel":"ip:10.1.0.10"}`); c != 401 {
		t.Fatalf("refresh after logout: %d", c)
	}

	// native IdP + exchange
	c, idm := call("POST", "/v1/idp/token", gw, `{"grant_type":"password","user":"alice","password":"correct horse","source":"ip:10.2.0.2"}`)
	if c != 200 || idm["id_token"] == nil {
		t.Fatalf("idp token: %d %v", c, idm)
	}
	c, ex := call("POST", "/v1/exchange", gw, `{"subject_token":"`+idm["id_token"].(string)+`","subject_token_type":"`+auth.TokenTypeNativeID+`","channel":"wg:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}`)
	if c != 200 || ex["access_token"] == nil {
		t.Fatalf("exchange: %d %v", c, ex)
	}
	if c, _ := call("POST", "/v1/exchange", gw, `{"subject_token":"x","subject_token_type":"nope","channel":"ip:10.2.0.2"}`); c != 400 {
		t.Fatalf("bad subject type: %d", c)
	}
	if c, _ := call("POST", "/v1/idp/token", gw, `{"grant_type":"refresh_token","refresh_token":"`+idm["refresh_token"].(string)+`"}`); c != 200 {
		t.Fatalf("idp refresh: %d", c)
	}
	if c, _ := call("POST", "/v1/idp/token", gw, `{"grant_type":"client_credentials"}`); c != 400 {
		t.Fatalf("bad grant: %d", c)
	}

	c, tm := call("POST", "/v1/admin/users/bob/token", org, "")
	if c != 200 {
		t.Fatalf("token: %d", c)
	}
	if c, _ := call("POST", "/v1/login", gw, `{"method":"token","user":"bob","secret":"`+tm["token"].(string)+`","channel":"ip:10.1.0.11"}`); c != 200 {
		t.Fatalf("token login: %d", c)
	}
	c, um := call("GET", "/v1/admin/users", org, "")
	if c != 200 || len(um["users"].([]any)) != 2 {
		t.Fatalf("users: %d %v", c, um)
	}
	if c, _ := call("DELETE", "/v1/admin/users/bob/credentials/token", org, ""); c != 204 {
		t.Fatalf("delete credential: %d", c)
	}
	if c, _ := call("DELETE", "/v1/admin/users/bob", org, ""); c != 404 {
		t.Fatalf("bob has nothing left: %d", c)
	}
	if c, _ := call("DELETE", "/v1/admin/users/alice", org, ""); c != 204 {
		t.Fatalf("delete alice: %d", c)
	}
}

func TestTokenAPI(t *testing.T) {
	dir := t.TempDir()
	s := &server{}
	var err error
	if s.tokens, err = apitoken.Open(filepath.Join(dir, "tokens.json"), roles...); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	first, admin, _ := s.tokens.Create("ptctl", roleAdmin, "host", nil, now)
	_, gw, _ := s.tokens.Create("ptgw", roleGateway, "host", nil, now)
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	call := func(method, path, tok, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	if c, _ := call("GET", "/v1/admin/tokens", gw, ""); c != 403 {
		t.Fatalf("gateway lists tokens: %d", c)
	}
	c, m := call("POST", "/v1/admin/tokens", admin, `{"name":"ptgw2","role":"gateway","on_behalf_of":"ptctl:token:t0123456789ab"}`)
	if c != 201 {
		t.Fatalf("create: %d %v", c, m)
	}
	secret, _ := m["secret"].(string)
	tok, _ := m["token"].(map[string]any)
	if tok["created_by"] != "ptctl:token:t0123456789ab via token:"+first.ID {
		t.Fatalf("created_by %v", tok["created_by"])
	}
	if c, _ := call("POST", "/v1/login", secret, `{"channel":"bad"}`); c != 400 {
		t.Fatal("new gateway token refused")
	}
	c, m = call("GET", "/v1/admin/tokens", admin, "")
	if b, _ := json.Marshal(m); c != 200 || strings.Contains(string(b), secret) || strings.Contains(string(b), "sha384") || len(m["tokens"].([]any)) != 3 {
		t.Fatalf("list: %d %s", c, b)
	}
	if c, _ := call("POST", "/v1/admin/tokens", admin, `{"name":"x","role":"root"}`); c != 422 {
		t.Fatalf("bad role: %d", c)
	}
	if c, _ := call("DELETE", "/v1/admin/tokens/"+tok["id"].(string), admin, ""); c != 200 {
		t.Fatalf("delete: %d", c)
	}
	if c, _ := call("POST", "/v1/login", secret, `{"channel":"bad"}`); c != 403 {
		t.Fatalf("revoked token still works: %d", c)
	}
	if c, _ := call("DELETE", "/v1/admin/tokens/"+first.ID, admin, ""); c != 409 {
		t.Fatalf("deleted the last admin token: %d", c)
	}
	if c, _ := call("DELETE", "/v1/admin/tokens/t999999999999", admin, ""); c != 404 {
		t.Fatalf("delete unknown: %d", c)
	}
}

func TestThrottleAPI(t *testing.T) {
	dir := t.TempDir()
	st, _ := auth.OpenStore(filepath.Join(dir, "store.json"))
	sk, err := loadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{}
	if s.tokens, err = apitoken.Open(filepath.Join(dir, "tokens.json"), roles...); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	_, admin, _ := s.tokens.Create("ptctl", roleAdmin, "host", nil, now)
	_, org, _ := s.tokens.Create("ptorg", roleOrg, "host", nil, now)
	_, gw, _ := s.tokens.Create("ptgw", roleGateway, "host", nil, now)
	s.svc = auth.NewService(st, auth.NewSigner(sk), auth.NewPassword(st, 1000), &auth.Token{Store: st})
	ts := httptest.NewServer(s.routes())
	defer ts.Close()
	call := func(method, path, tok, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	for range 5 {
		s.svc.Login(t.Context(), "password", "nobody", "", "wrong", "ip:10.1.0.30", false)
	}
	for _, tok := range []string{gw, org} {
		if c, _ := call("GET", "/v1/admin/throttles", tok, ""); c != 403 {
			t.Fatalf("non-admin lists throttles: %d", c)
		}
		if c, _ := call("POST", "/v1/admin/throttles/clear", tok, `{"keys":["chn:ip:10.1.0.30"]}`); c != 403 {
			t.Fatalf("non-admin clears throttles: %d", c)
		}
	}
	c, m := call("GET", "/v1/admin/throttles", admin, "")
	if c != 200 || len(m["throttles"].([]any)) != 2 {
		t.Fatalf("list: %d %v", c, m)
	}
	for _, body := range []string{`{"keys":[]}`, `{"keys":[""]}`, `{"keys":["chn:a b"]}`, `{"keys":["` + strings.Repeat("x", 161) + `"]}`, `{"keys":["chn:x"],"on_behalf_of":"` + strings.Repeat("x", 97) + `"}`} {
		if c, _ := call("POST", "/v1/admin/throttles/clear", admin, body); c != 400 {
			t.Errorf("bad clear %s: %d", body, c)
		}
	}
	// a console login's failures are kept under its source ("src:"): listed and cleared like the rest
	s.svc.ConsoleLogin(t.Context(), "password", "someone", "", "wrong", "ptctl:10.0.0.1")
	c, m = call("GET", "/v1/admin/throttles", admin, "")
	keys := []string{}
	for _, x := range m["throttles"].([]any) {
		keys = append(keys, x.(map[string]any)["key"].(string))
	}
	if !slices.Contains(keys, "src:ptctl:10.0.0.1") {
		t.Fatalf("console source key missing: %v", keys)
	}
	body, _ := json.Marshal(map[string]any{"keys": keys})
	c, m = call("POST", "/v1/admin/throttles/clear", admin, string(body))
	if c != 200 || len(m["cleared"].([]any)) != len(keys) {
		t.Fatalf("clear: %d %v", c, m)
	}
	if _, m := call("GET", "/v1/admin/throttles", admin, ""); len(m["throttles"].([]any)) != 0 {
		t.Fatalf("after clear: %v", m)
	}
}
