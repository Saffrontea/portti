package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakePtorg: logins give "console-tok-1" (then "console-tok-2" on refresh);
// /api/orgs/oaaa00000001/... answers who called.
func fakePtorg(t *testing.T) (*httptest.Server, *[]string) {
	var seen []string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		if in["password"] != "pw" {
			http.Error(w, `{"error":"user name or password is incorrect"}`, 401)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"token": "console-tok-1", "expires_in": 30, "refresh_token": "refresh-1", "refresh_expires_in": 3600,
			"org_id": "oaaa00000001", "org_name": "Acme", "user": "alice"})
	})
	mux.HandleFunc("POST /api/login/refresh", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"token": "console-tok-2", "expires_in": 600, "refresh_token": "refresh-2"})
	})
	mux.HandleFunc("POST /api/logout", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	mux.HandleFunc("/api/orgs/{org}/", func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		w.Header().Set("ETag", `"4"`)
		w.Write([]byte(`{"ok":true}`))
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, &seen
}

func TestBFF(t *testing.T) {
	zs, seen := fakePtorg(t)
	b := &bff{ptorg: zs.URL, hc: zs.Client(), sessions: map[string]*session{}}
	ts := httptest.NewServer(b.routes())
	defer ts.Close()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	do := func(method, path, body string, csrf bool) (int, string) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if csrf {
			req.Header.Set("X-Portti-CSRF", "1")
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if st, _ := do("GET", "/api/orgs/oaaa00000001/users", "", false); st != 401 {
		t.Errorf("before login: %d", st)
	}
	if st, _ := do("POST", "/session/login", `{"user":"alice@acme.example","password":"pw"}`, false); st != 403 {
		t.Errorf("login without the CSRF header: %d", st)
	}
	if st, _ := do("POST", "/session/login", `{"user":"alice@acme.example","password":"nope"}`, true); st != 401 {
		t.Errorf("wrong password: %d", st)
	}
	st, body := do("POST", "/session/login", `{"user":"alice@acme.example","password":"pw"}`, true)
	if st != 200 || strings.Contains(body, "console-tok") || strings.Contains(body, "refresh-") {
		t.Fatalf("login: %d %s (no token reaches the page)", st, body)
	}
	u, _ := http.NewRequest("GET", ts.URL, nil)
	ck := jar.Cookies(u.URL)
	if len(ck) != 1 || ck[0].Name != cookieName {
		t.Fatalf("cookie: %v", ck)
	}
	// the token expires within a minute: the BFF renews it before passing the call on
	if st, _ := do("GET", "/api/orgs/oaaa00000001/users", "", false); st != 200 {
		t.Errorf("proxied read: %d", st)
	}
	if st, _ := do("POST", "/api/orgs/oaaa00000001/groups", `{"name":"x"}`, false); st != 403 {
		t.Errorf("a change without the CSRF header: %d", st)
	}
	if st, _ := do("POST", "/api/orgs/oaaa00000001/groups", `{"name":"x"}`, true); st != 200 {
		t.Errorf("a change: %d", st)
	}
	if st, _ := do("GET", "/api/orgs/obbb00000002/users", "", false); st != 403 {
		t.Errorf("another org: %d", st)
	}
	want := []string{"GET /api/orgs/oaaa00000001/users Bearer console-tok-2", "POST /api/orgs/oaaa00000001/groups Bearer console-tok-2"}
	if strings.Join(*seen, "\n") != strings.Join(want, "\n") {
		t.Errorf("ptorg saw:\n%s", strings.Join(*seen, "\n"))
	}
	if st, _ := do("POST", "/session/logout", "", true); st != 204 {
		t.Errorf("logout: %d", st)
	}
	if st, _ := do("GET", "/api/orgs/oaaa00000001/users", "", false); st != 401 {
		t.Errorf("after logout: %d", st)
	}
	// a session ends when its refresh token's life does
	b.mu.Lock()
	for _, s := range b.sessions {
		s.rexp = time.Now()
	}
	b.mu.Unlock()
}
