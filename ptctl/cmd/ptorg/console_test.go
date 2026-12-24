package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"portti/ptctl/internal/auth"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptauthc"
)

// fakePtauth serves the two ptauth endpoints the console uses, from a real
// auth.Service. alice of orgA (u000000000001) has password "correct horse".
func fakePtauth(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := auth.OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pw := auth.NewPassword(st, 1000)
	svc := auth.NewService(st, auth.NewSigner(k), pw)
	c, err := pw.Enroll("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredential("u000000000001", auth.KindOrg, "password", c); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []auth.JWK{svc.Signer.JWK()}})
	})
	mux.HandleFunc("POST /v1/console/token", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			GrantType    string `json:"grant_type"`
			User         string `json:"user"`
			Login        string `json:"login"`
			Password     string `json:"password"`
			RefreshToken string `json:"refresh_token"`
			Source       string `json:"source"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		var res *auth.ConsoleResult
		var err error
		if in.GrantType == "refresh_token" {
			res, err = svc.ConsoleRefresh(in.RefreshToken)
		} else {
			res, err = svc.ConsoleLogin(context.Background(), "password", in.User, in.Login, in.Password, in.Source)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /v1/console/logout", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			RefreshToken string `json:"refresh_token"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		if err := svc.ConsoleLogout(in.RefreshToken); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	// credential admin (ptorg relays these): a token that must never reach the audit log
	mux.HandleFunc("POST /v1/admin/users/{name}/token", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"user": r.PathValue("name"), "token": "tok-SECRET-0123456789"})
	})
	mux.HandleFunc("PUT /v1/admin/users/{name}/password", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Password string }
		json.NewDecoder(r.Body).Decode(&in)
		c, err := pw.Enroll(in.Password)
		if err == nil {
			err = st.SetCredential(r.PathValue("name"), auth.KindOrg, "password", c)
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /v1/admin/users/{name}", func(w http.ResponseWriter, r *http.Request) {
		st.DeleteUser(r.PathValue("name"))
		w.WriteHeader(http.StatusNoContent)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOrgAdmins(t *testing.T) {
	s := testServer(t)
	zs := fakePtauth(t)
	s.ptauth = ptauthc.New(zs.URL, "ptauth-org-token-x")
	login := func(body string) *httptest.ResponseRecorder { return call(s.login, "POST", body, nil, nil) }

	// not an admin yet: the password is right, but no token
	if w := login(`{"user":"alice@acme.example","password":"correct horse"}`); w.Code != 403 {
		t.Fatalf("non-admin login: %d %s", w.Code, w.Body)
	}
	if w := call(s.putOrgPolicy, "PUT", `{"default":"allow","admins":{"groups":["eng"]}}`, map[string]string{"org": orgA}, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := login(`{"user":"alice@acme.example","password":"nope"}`); w.Code != 401 {
		t.Errorf("wrong password: %d", w.Code)
	}
	if w := login(`{"user":"alice","password":"correct horse"}`); w.Code != 401 {
		t.Errorf("a bare name with no org: %d", w.Code)
	}
	if w := login(`{"org_id":"` + orgB + `","user":"alice@acme.example","password":"correct horse"}`); w.Code != 401 {
		t.Errorf("org id and login domain disagree: %d", w.Code)
	}
	w := login(`{"org_id":"` + orgA + `","user":"alice","password":"correct horse"}`)
	if w.Code != 200 {
		t.Fatalf("admin login: %d %s", w.Code, w.Body)
	}
	type loginRes struct {
		Token   string `json:"token"`
		Refresh string `json:"refresh_token"`
		Org     string `json:"org_id"`
	}
	var res loginRes
	json.Unmarshal(w.Body.Bytes(), &res)
	if res.Org != orgA || res.Token == "" || res.Refresh == "" {
		t.Fatalf("login: %s", w.Body)
	}
	// the session brings a fresh token (and a new refresh token)
	w = call(s.refreshLogin, "POST", `{"refresh_token":"`+res.Refresh+`"}`, nil, nil)
	var res2 loginRes
	json.Unmarshal(w.Body.Bytes(), &res2)
	if w.Code != 200 || res2.Token == "" || res2.Refresh == "" || res2.Refresh == res.Refresh || res2.Org != orgA {
		t.Fatalf("refresh: %d %s", w.Code, w.Body)
	}
	if w := call(s.refreshLogin, "POST", `{"refresh_token":"`+res.Refresh+`"}`, nil, nil); w.Code != 401 {
		t.Errorf("spent refresh token: %d", w.Code)
	}
	if w := call(s.logout, "POST", `{"refresh_token":"`+res2.Refresh+`"}`, nil, nil); w.Code != 204 {
		t.Fatalf("logout: %d %s", w.Code, w.Body)
	}
	if w := call(s.refreshLogin, "POST", `{"refresh_token":"`+res2.Refresh+`"}`, nil, nil); w.Code != 401 {
		t.Errorf("refresh after logout: %d", w.Code)
	}
	w = login(`{"org_id":"` + orgA + `","user":"alice","password":"correct horse"}`)
	json.Unmarshal(w.Body.Bytes(), &res)
	code := func(method, path, tok string) int {
		r := httptest.NewRequest(method, path, strings.NewReader(""))
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		s.routes(sideConsole).ServeHTTP(w, r)
		return w.Code
	}
	for _, c := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/orgs/" + orgA + "/users", 200},
		{"GET", "/api/orgs/" + orgA + "/groups", 200},
		{"GET", "/api/orgs/" + orgA + "/policy", 200},
		{"GET", "/api/orgs/" + orgB + "/users", 403}, // another org
		{"GET", "/api/orgs", 404},                    // the registry is the operator's (ptctl)
		{"PUT", "/api/orgs/" + orgA, 405},            // so is the org's wiring
		{"GET", "/api/contents", 404},                // the gateway side
		{"PUT", "/api/orgs/" + orgA + "/policy", 400},
	} {
		if got := code(c.method, c.path, res.Token); got != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, got, c.want)
		}
	}
	// taken out of the admins: the token stops working at once
	if w := call(s.putOrgPolicy, "PUT", `{"default":"allow"}`, map[string]string{"org": orgA}, nil); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if got := code("GET", "/api/orgs/"+orgA+"/users", res.Token); got != 403 {
		t.Errorf("after removal from admins: %d", got)
	}
	if w := call(s.refreshLogin, "POST", `{"refresh_token":"`+res.Refresh+`"}`, nil, nil); w.Code != 403 {
		t.Errorf("refresh after removal from admins: %d %s", w.Code, w.Body)
	}
	if got := code("GET", "/api/orgs/"+orgA+"/users", "not.a.token"); got != 403 {
		t.Errorf("garbage token: %d", got)
	}
}

func TestUnknownLoginSame(t *testing.T) {
	if policy.UnknownLogin != auth.UnknownLogin {
		t.Fatal("policy.UnknownLogin and auth.UnknownLogin differ")
	}
}
