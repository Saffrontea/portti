package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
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
	"portti/ptctl/internal/auth"
	"portti/ptctl/internal/ptauthc"
)

// fakePtauth: the ptauth endpoints ptctl's operators use, from a real
// auth.Service (as the role admin sees it: operator users).
func fakePtauth(t *testing.T) *httptest.Server {
	t.Helper()
	st, err := auth.OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pw := auth.NewPassword(st, 1000)
	svc := auth.NewService(st, auth.NewSigner(k), pw)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/console/token", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		var res *auth.ConsoleResult
		var err error
		if in["grant_type"] == "refresh_token" {
			res, err = svc.ConsoleRefresh(in["refresh_token"])
		} else {
			res, err = svc.ConsoleLogin(context.Background(), "password", in["user"], in["login"], in["password"], in["source"])
		}
		if err != nil {
			http.Error(w, `{"error":"no"}`, http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("POST /v1/console/logout", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		svc.ConsoleLogout(in["refresh_token"])
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("PUT /v1/admin/users/{name}/password", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		c, err := pw.Enroll(in["password"])
		if err == nil {
			err = st.SetCredential(r.PathValue("name"), auth.KindOperator, "password", c)
		}
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /v1/admin/users/{name}", func(w http.ResponseWriter, r *http.Request) {
		st.DeleteUser(r.PathValue("name"))
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /v1/admin/users", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"users": st.Users(time.Now(), auth.KindOperator)})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// browser: a cookie jar's worth of client against the admin side.
type browser struct {
	t      *testing.T
	mux    *http.ServeMux
	cookie string
}

func (b *browser) do(method, path, body string, csrf bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: b.cookie})
	}
	if csrf {
		r.Header.Set("X-Portti-CSRF", "1")
	}
	r.RemoteAddr = "192.0.2.50:4000"
	w := httptest.NewRecorder()
	b.mux.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			b.cookie = c.Value
		}
	}
	return w
}

func TestOperators(t *testing.T) {
	s := testServer(t)
	zs := fakePtauth(t)
	s.ptauth = ptauthc.New(zs.URL, "ptauth-admin")
	adm, agt := issueTokens(t, s)
	c := client{t, s.routes(sideBoth)}
	c.json("POST", "/api/agents/report", agt, `{"frame_applied":2,"fibs":8}`, 204, nil)

	// the first operator: invited with an admin API token issued on the host
	var inv struct{ Code string }
	c.json("POST", "/api/operators/invite", adm, `{"name":"kaori"}`, 201, &inv)
	if !strings.HasPrefix(inv.Code, "zop_") {
		t.Fatalf("code %q", inv.Code)
	}
	accept := func(name, code, pw string) int {
		return c.do("POST", "/api/operators/accept", "", fmt.Sprintf(`{"name":%q,"code":%q,"password":%q}`, name, code, pw)).Code
	}
	if st := accept("kaori", inv.Code+"x", "a long operator password"); st != 403 {
		t.Errorf("wrong code: %d", st)
	}
	if st := accept("aki", inv.Code, "a long operator password"); st != 403 {
		t.Errorf("another name: %d", st)
	}
	if st := accept("kaori", inv.Code, "short"); st != 422 {
		t.Errorf("short password: %d", st)
	}
	if st := accept("kaori", inv.Code, "a long operator password"); st != 201 {
		t.Fatalf("accept: %d", st)
	}
	if st := accept("kaori", inv.Code, "a long operator password"); st != 403 {
		t.Errorf("used twice: %d", st)
	}

	b := &browser{t: t, mux: s.routes(sideAdmin)}
	if w := b.do("POST", "/api/login", `{"user":"kaori","password":"wrong-wrong-wrong"}`, false); w.Code != 401 || b.cookie != "" {
		t.Errorf("wrong password: %d", w.Code)
	}
	if w := b.do("POST", "/api/login", `{"user":"nobody","password":"a long operator password"}`, false); w.Code != 401 {
		t.Errorf("unknown: %d", w.Code)
	}
	w := b.do("POST", "/api/login", `{"user":"kaori","password":"a long operator password"}`, false)
	if w.Code != 200 || b.cookie == "" || strings.Contains(w.Body.String(), "token") {
		t.Fatalf("login: %d %s (no token in the answer)", w.Code, w.Body)
	}
	sid := b.cookie
	if ck := w.Result().Cookies()[0]; !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
		t.Errorf("cookie: %+v", ck)
	}
	if w := b.do("GET", "/api/orgs", "", false); w.Code != 200 {
		t.Errorf("read with the session: %d", w.Code)
	}
	// the console token about to end: renewed (the refresh token rotates)
	s.ops.mu.Lock()
	ss := s.ops.sessions[sid]
	tok0, ref0 := ss.token, ss.refresh
	ss.exp = time.Now()
	s.ops.mu.Unlock()
	if w := b.do("GET", "/api/orgs", "", false); w.Code != 200 {
		t.Errorf("read after renewal: %d", w.Code)
	}
	s.ops.mu.Lock()
	if ss.token == tok0 || ss.refresh == ref0 || time.Until(ss.exp) < time.Minute {
		t.Error("not renewed")
	}
	s.ops.mu.Unlock()
	if w := b.do("POST", "/api/orgs", `{"name":"Theta"}`, false); w.Code != 403 {
		t.Errorf("a change without the CSRF header: %d", w.Code)
	}
	if w := b.do("POST", "/api/orgs", `{"name":"Theta"}`, true); w.Code != 201 {
		t.Errorf("a change: %d %s", w.Code, w.Body)
	}
	// an operator invites the next one; the record says who
	w = b.do("POST", "/api/operators/invite", `{"name":"aki"}`, true)
	if w.Code != 201 {
		t.Fatalf("operator invites: %d", w.Code)
	}
	var list struct {
		Operators []struct {
			ID, Name  string
			CreatedBy string `json:"created_by"`
			Methods   []string
		}
		Invites []struct {
			Name      string
			CreatedBy string `json:"created_by"`
		}
	}
	json.Unmarshal(b.do("GET", "/api/operators", "", false).Body.Bytes(), &list)
	kaori := list.Operators[0].ID
	if len(list.Operators) != 1 || list.Operators[0].Name != "kaori" || !strings.HasPrefix(list.Operators[0].CreatedBy, "token:") ||
		len(list.Operators[0].Methods) != 1 || len(list.Invites) != 1 || list.Invites[0].CreatedBy != "operator:"+kaori {
		t.Errorf("operators: %+v", list)
	}
	if w := b.do("DELETE", "/api/operators/invites/aki", "", true); w.Code != 204 {
		t.Errorf("withdraw: %d", w.Code)
	}
	if w := b.do("DELETE", "/api/operators/invites/aki", "", true); w.Code != 404 {
		t.Errorf("withdraw twice: %d", w.Code)
	}
	// the session is not a token: not on the agent side
	if w := (&browser{t: t, mux: s.routes(sideAgent), cookie: b.cookie}).do("GET", "/api/invites", "", false); w.Code != 401 {
		t.Errorf("session on the agent side: %d", w.Code)
	}
	if w := b.do("POST", "/api/logout", "", true); w.Code != 204 {
		t.Errorf("logout: %d", w.Code)
	}
	if w := b.do("GET", "/api/orgs", "", false); w.Code != 401 {
		t.Errorf("after logout: %d", w.Code)
	}
	// removed: the session ends, the login fails
	b2 := &browser{t: t, mux: s.routes(sideAdmin)}
	b2.do("POST", "/api/login", `{"user":"kaori","password":"a long operator password"}`, false)
	c.json("DELETE", "/api/operators/"+kaori, adm, "", 204, nil)
	if w := b2.do("GET", "/api/orgs", "", false); w.Code != 401 {
		t.Errorf("a removed operator's session: %d", w.Code)
	}
	if w := b2.do("POST", "/api/login", `{"user":"kaori","password":"a long operator password"}`, false); w.Code != 401 {
		t.Errorf("a removed operator's login: %d", w.Code)
	}

	recs, _ := s.audit.List(0, 200, func(*audit.Record) bool { return true })
	got := map[string]bool{}
	for _, r := range recs {
		got[fmt.Sprintf("%s %s %d %s", r.Actor.Kind, r.Action, r.Status, r.Actor.Name)] = true
	}
	for _, want := range []string{
		"operator POST /api/orgs 201 kaori",
		"operator POST /api/orgs 403 kaori",
		"operator POST /api/operators/invite 201 kaori",
		"login POST /api/login 200 kaori",
		"login POST /api/operators/accept 201 kaori",
		"operator POST /api/logout 204 kaori",
		"token DELETE /api/operators/{id} 204 test admin",
	} {
		if !got[want] {
			t.Errorf("audit lacks %q", want)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(s.dataDir, "audit.jsonl"))
	opsFile, _ := os.ReadFile(operatorsPath(s.dataDir))
	for _, secret := range []string{inv.Code, "a long operator password", sid} {
		if strings.Contains(string(raw), secret) || strings.Contains(string(opsFile), secret) {
			t.Error("a secret was written down")
		}
	}
}
