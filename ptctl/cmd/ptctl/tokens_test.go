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

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/ptauthc"
)

func TestTokenAPI(t *testing.T) {
	s := testServer(t)
	admin, agent := issueTokens(t, s)
	first, _ := apitoken.ParseID(admin)

	// ptauth's token API, as far as ptctl relays it
	zst, err := apitoken.Open(filepath.Join(t.TempDir(), "tokens.json"), "admin", "gateway")
	if err != nil {
		t.Fatal(err)
	}
	var onBehalf string
	zmux := http.NewServeMux()
	zmux.HandleFunc("POST /v1/admin/tokens", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Name, Role, On_behalf_of string }
		json.NewDecoder(r.Body).Decode(&in)
		onBehalf = in.On_behalf_of
		tok, secret, err := zst.Create(in.Name, in.Role, in.On_behalf_of, nil, time.Now())
		if err != nil {
			http.Error(w, `{"error":"bad"}`, 422)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]any{"token": tok, "secret": secret})
	})
	zmux.HandleFunc("DELETE /v1/admin/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
		tok, found, _ := zst.Delete(r.PathValue("id"), nil)
		if !found {
			http.Error(w, `{"error":"no such token"}`, 404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"token": tok})
	})
	zs := httptest.NewServer(zmux)
	defer zs.Close()
	s.ptauth = ptauthc.New(zs.URL, "x")

	mux := s.routes(sideAdmin)
	do := func(method, path, tok, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.RemoteAddr = "192.0.2.8:1000"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	var created struct {
		Token  apitoken.Token `json:"token"`
		Secret string         `json:"secret"`
	}

	// a global admin issues a token for another one
	w := do("POST", "/api/tokens", admin, `{"name":"ops: kaori","role":"admin"}`)
	if w.Code != 201 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	json.Unmarshal(w.Body.Bytes(), &created)
	kaori, kaoriID := created.Secret, created.Token.ID
	if created.Token.CreatedBy != "token:"+first {
		t.Errorf("created_by %q", created.Token.CreatedBy)
	}
	if w := do("GET", "/api/frame", kaori, ""); w.Code != 200 {
		t.Fatalf("new token: %d", w.Code)
	}
	if w := do("POST", "/api/tokens", agent, `{"name":"x","role":"admin"}`); w.Code != 403 {
		t.Fatalf("agent issues a token: %d", w.Code)
	}
	if w := do("POST", "/api/tokens", admin, `{"name":"x","role":"root"}`); w.Code != 422 {
		t.Fatalf("bad role: %d", w.Code)
	}
	w = do("GET", "/api/tokens", kaori, "")
	if w.Code != 200 || strings.Contains(w.Body.String(), kaori) || strings.Contains(w.Body.String(), "sha384") {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}

	// kaori revokes the first admin token; it stops working at once
	if w := do("DELETE", "/api/tokens/"+first, kaori, ""); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/frame", admin, ""); w.Code != 403 {
		t.Fatalf("revoked token: %d", w.Code)
	}
	// the last admin token stays
	if w := do("DELETE", "/api/tokens/"+kaoriID, kaori, ""); w.Code != 409 {
		t.Fatalf("deleted the last admin token: %d", w.Code)
	}
	if w := do("DELETE", "/api/tokens/t999999999999", kaori, ""); w.Code != 404 {
		t.Fatalf("delete unknown: %d", w.Code)
	}
	if w := do("GET", "/api/frame", kaori[:len(kaori)-2]+"xx", ""); w.Code != 403 {
		t.Fatalf("wrong secret: %d", w.Code)
	}

	// ptauth's tokens, relayed
	w = do("POST", "/api/ptauth/tokens", kaori, `{"name":"ptgw2","role":"gateway"}`)
	if w.Code != 201 {
		t.Fatalf("ptauth create: %d %s", w.Code, w.Body)
	}
	json.Unmarshal(w.Body.Bytes(), &created)
	zsecret := created.Secret
	if onBehalf != "ptctl:token:"+kaoriID {
		t.Errorf("on_behalf_of %q", onBehalf)
	}
	if w := do("DELETE", "/api/ptauth/tokens/"+created.Token.ID, kaori, ""); w.Code != 200 {
		t.Fatalf("ptauth delete: %d %s", w.Code, w.Body)
	}

	// issued on the host: recorded when noticed
	host, _ := apitoken.Open(filepath.Join(s.dataDir, "tokens.json"), tokenRoles...)
	hostTok, _, err := host.Create("bootstrap", tokenAdmin, "host", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	do("GET", "/api/frame", kaori, "")

	recs, _ := s.audit.List(0, 100, func(*audit.Record) bool { return true })
	got := []string{}
	for i := len(recs) - 1; i >= 0; i-- {
		r := recs[i]
		got = append(got, fmt.Sprintf("%s:%s %s %d %s %v %v", r.Actor.Kind, r.Actor.TokenID, r.Action, r.Status, r.Refused, r.Target, r.Detail["role"]))
	}
	want := []string{
		"token:" + first + " POST /api/tokens 201  map[] admin",
		"token:" + agentID(t, agent) + " POST /api/tokens 403 token not allowed here map[] <nil>",
		"token:" + first + " POST /api/tokens 422  map[] <nil>",
		"token:" + kaoriID + " DELETE /api/tokens/{id} 200  map[id:" + first + "] admin",
		"token:" + first + " GET /api/frame 403 no such token (revoked?) map[] <nil>",
		"token:" + kaoriID + " DELETE /api/tokens/{id} 409  map[id:" + kaoriID + "] <nil>",
		"token:" + kaoriID + " DELETE /api/tokens/{id} 404  map[id:t999999999999] <nil>",
		"token:" + kaoriID + " GET /api/frame 403 wrong token map[] <nil>",
		"token:" + kaoriID + " POST /api/ptauth/tokens 201  map[] gateway",
		"token:" + kaoriID + " DELETE /api/ptauth/tokens/{id} 200  map[id:" + created.Token.ID + "] gateway",
		"host: token issued on the host 0  map[id:" + hostTok.ID + "] admin",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	raw, _ := os.ReadFile(filepath.Join(s.dataDir, "audit.jsonl"))
	for _, secret := range []string{admin, kaori, zsecret, kaori[len(kaori)-43:]} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("the audit log holds a token")
		}
	}
}

func agentID(t *testing.T, secret string) string {
	id, ok := apitoken.ParseID(secret)
	if !ok {
		t.Fatal("not a token")
	}
	return id
}

func TestPtauthThrottlesRelay(t *testing.T) {
	s := testServer(t)
	admin, agent := issueTokens(t, s)
	first, _ := apitoken.ParseID(admin)
	var cleared struct {
		Keys       []string `json:"keys"`
		OnBehalfOf string   `json:"on_behalf_of"`
	}
	zmux := http.NewServeMux()
	zmux.HandleFunc("GET /v1/admin/throttles", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"throttles":[{"key":"chn:ip:10.1.0.30","failures":5,"blocked":true,"until":"2026-12-24T00:05:00Z"}]}`))
	})
	zmux.HandleFunc("POST /v1/admin/throttles/clear", func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&cleared)
		json.NewEncoder(w).Encode(map[string]any{"cleared": cleared.Keys})
	})
	zs := httptest.NewServer(zmux)
	defer zs.Close()
	s.ptauth = ptauthc.New(zs.URL, "x")
	mux := s.routes(sideAdmin)
	do := func(method, path, tok, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		r.RemoteAddr = "192.0.2.8:1000"
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", "/api/ptauth/throttles", agent, ""); w.Code != 403 {
		t.Fatalf("agent token: %d", w.Code)
	}
	if w := do("GET", "/api/ptauth/throttles", admin, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"blocked":true`) {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	w := do("POST", "/api/ptauth/throttles/clear", admin, `{"keys":["chn:ip:10.1.0.30"]}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "chn:ip:10.1.0.30") {
		t.Fatalf("clear: %d %s", w.Code, w.Body)
	}
	if cleared.OnBehalfOf != "ptctl:token:"+first || len(cleared.Keys) != 1 {
		t.Fatalf("relayed: %+v", cleared)
	}
	recs, _ := s.audit.List(0, 100, func(r *audit.Record) bool { return r.Action == "POST /api/ptauth/throttles/clear" })
	if len(recs) != 1 || recs[0].Status != 200 || fmt.Sprint(recs[0].Detail["keys"]) != "[chn:ip:10.1.0.30]" {
		t.Fatalf("audit: %+v", recs)
	}
}
