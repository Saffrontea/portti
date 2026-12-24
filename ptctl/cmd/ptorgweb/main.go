// ptorgweb — the org console's BFF (docs/org-plane.md).
//
// Serves the org admins' page and stands between their browsers and ptorg's
// console API. It holds no authority of its own: no token of any service.
// A login (an org admin's credentials, an invitation, or a support grant)
// is passed to ptorg; what ptorg answers (a console token and its session's
// refresh token, or the grant) is kept here, in memory, under a random
// session id the browser gets as an HttpOnly, SameSite=Strict cookie: no
// token ever reaches the page. Each API call of the page is passed on to
// ptorg with the session's own credential, for the session's org only;
// calls that change something also need the X-Portti-CSRF header (a page of
// another site can neither send it nor the cookie).
package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

//go:embed ui.html
var uiHTML []byte

const cookieName = "ptorg_session"

// session: one browser's login.
type session struct {
	kind    string // "admin" | "support"
	org     string
	orgName string
	user    string // display
	token   string // console token or grant token
	refresh string // console session's refresh token ("" for support)
	exp     time.Time
	rexp    time.Time // when the session ends
}

type bff struct {
	ptorg  string
	hc     *http.Client
	secure bool // cookies only over TLS

	mu       sync.Mutex
	sessions map[string]*session
}

func main() {
	listen := flag.String("listen", "10.0.0.8:8080", "where org admins' browsers reach the console")
	ptorg := flag.String("ptorg", "http://127.0.0.1:8091", "ptorg's console side")
	tlsCert := flag.String("tls-cert", "", "TLS certificate (PEM); empty = plain HTTP (lab)")
	tlsKey := flag.String("tls-key", "", "TLS private key (PEM)")
	flag.Parse()
	httpx.SetProduct("ptorgweb")
	b := &bff{ptorg: strings.TrimRight(*ptorg, "/"), hc: &http.Client{Timeout: 30 * time.Second, Transport: httpx.Transport(nil)}, secure: *tlsCert != "", sessions: map[string]*session{}}
	go b.sweep()
	srv := &http.Server{Addr: *listen, Handler: b.routes(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("ptorgweb on %s (ptorg %s)", *listen, b.ptorg)
	if *tlsCert != "" {
		log.Fatal(srv.ListenAndServeTLS(*tlsCert, *tlsKey))
	}
	log.Fatal(srv.ListenAndServe())
}

func (b *bff) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Write(uiHTML)
	})
	mux.HandleFunc("GET /session", b.whoami)
	mux.HandleFunc("POST /session/login", b.csrf(b.login))
	mux.HandleFunc("POST /session/invite", b.csrf(b.invite))
	mux.HandleFunc("POST /session/support", b.csrf(b.support))
	mux.HandleFunc("POST /session/logout", b.csrf(b.logout))
	mux.HandleFunc("/api/orgs/{org}/", b.proxy)
	mux.HandleFunc("/api/orgs/{org}", b.proxy)
	return mux
}

// csrf: a call that changes something comes from this page (a custom
// header, which no other site's page can send here without a preflight
// this server never answers).
func (b *bff) csrf(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Portti-CSRF") == "" {
			httpx.Error(w, http.StatusForbidden, "missing X-Portti-CSRF")
			return
		}
		h(w, r)
	}
}

// call ptorg: status, body.
func (b *bff) call(r *http.Request, method, path, token string, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(r.Context(), method, b.ptorg+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, h := range []string{"If-Match", "If-None-Match"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	req.Header.Set("X-Portti-Client", host)
	resp, err := b.hc.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, out, resp.Header, err
}

func newID() string {
	k := make([]byte, 32)
	rand.Read(k)
	return hex.EncodeToString(k)
}

func (b *bff) setCookie(w http.ResponseWriter, id string, until time.Time) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, Secure: b.secure,
		SameSite: http.SameSiteStrictMode, Expires: until})
}

// current: the request's session (nil = none or ended).
func (b *bff) current(r *http.Request) (string, *session) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.sessions[c.Value]
	if s == nil || time.Now().After(s.rexp) {
		delete(b.sessions, c.Value)
		return "", nil
	}
	return c.Value, s
}

// sweep drops ended sessions.
func (b *bff) sweep() {
	for range time.Tick(time.Minute) {
		b.mu.Lock()
		for id, s := range b.sessions {
			if time.Now().After(s.rexp) {
				delete(b.sessions, id)
			}
		}
		b.mu.Unlock()
	}
}

// adopt keeps ptorg's login answer as a new session.
func (b *bff) adopt(w http.ResponseWriter, body []byte) {
	var res struct {
		Token            string `json:"token"`
		ExpiresIn        int    `json:"expires_in"`
		RefreshToken     string `json:"refresh_token"`
		RefreshExpiresIn int    `json:"refresh_expires_in"`
		OrgID            string `json:"org_id"`
		OrgName          string `json:"org_name"`
		User             string `json:"user"`
	}
	if json.Unmarshal(body, &res) != nil || res.Token == "" {
		httpx.Error(w, http.StatusBadGateway, "ptorg's answer was not a login")
		return
	}
	now := time.Now()
	s := &session{kind: "admin", org: res.OrgID, orgName: res.OrgName, user: res.User, token: res.Token, refresh: res.RefreshToken,
		exp: now.Add(time.Duration(res.ExpiresIn) * time.Second), rexp: now.Add(time.Duration(res.RefreshExpiresIn) * time.Second)}
	id := newID()
	b.mu.Lock()
	b.sessions[id] = s
	b.mu.Unlock()
	b.setCookie(w, id, s.rexp)
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, view(s))
}

func view(s *session) map[string]any {
	return map[string]any{"kind": s.kind, "org_id": s.org, "org_name": s.orgName, "user": s.user, "ends_at": s.rexp.UTC()}
}

func (b *bff) whoami(w http.ResponseWriter, r *http.Request) {
	_, s := b.current(r)
	if s == nil {
		httpx.Error(w, http.StatusUnauthorized, "not logged in")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, view(s))
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := httpx.ReadAllLimit(w, r, 64<<10)
	if err != nil {
		httpx.Error(w, http.StatusRequestEntityTooLarge, err.Error())
		return nil, false
	}
	return body, true
}

func relay(w http.ResponseWriter, st int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(st)
	w.Write(body)
}

// login: POST /session/login {org_id?, user, password} (ptorg's /api/login).
func (b *bff) login(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	st, out, _, err := b.call(r, "POST", "/api/login", "", body)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptorg did not answer")
		return
	}
	if st != http.StatusOK {
		relay(w, st, out)
		return
	}
	b.adopt(w, out)
}

// invite: POST /session/invite {org_id, code, user, password} — accept the
// invitation, then log in with what was chosen.
func (b *bff) invite(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var in struct {
		OrgID    string `json:"org_id"`
		Code     string `json:"code"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if json.Unmarshal(body, &in) != nil {
		httpx.Error(w, http.StatusBadRequest, "bad JSON")
		return
	}
	st, out, _, err := b.call(r, "POST", "/api/invite/accept", "", body)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptorg did not answer")
		return
	}
	if st != http.StatusCreated {
		relay(w, st, out)
		return
	}
	lb, _ := json.Marshal(map[string]string{"org_id": in.OrgID, "user": in.User, "password": in.Password})
	st, out, _, err = b.call(r, "POST", "/api/login", "", lb)
	if err != nil || st != http.StatusOK {
		httpx.Error(w, http.StatusBadGateway, "the invitation was accepted; log in now")
		return
	}
	b.adopt(w, out)
}

// support: POST /session/support {org_id, token} — a support grant the
// org gave: read only, until it ends (ptorg says).
func (b *bff) support(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrgID string `json:"org_id"`
		Token string `json:"token"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	if !policy.ValidID(in.OrgID) || !strings.HasPrefix(in.Token, "zsup_") {
		httpx.Error(w, http.StatusBadRequest, "an org id and a support token (zsup_…)")
		return
	}
	st, out, _, err := b.call(r, "GET", "/api/orgs/"+in.OrgID, in.Token, nil)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptorg did not answer")
		return
	}
	if st != http.StatusOK {
		relay(w, st, out)
		return
	}
	var o struct {
		Name string `json:"name"`
	}
	json.Unmarshal(out, &o)
	// ptorg ends the grant when it ends; this session lasts at most a day
	s := &session{kind: "support", org: in.OrgID, orgName: o.Name, user: "support", token: in.Token,
		exp: time.Now().Add(24 * time.Hour), rexp: time.Now().Add(24 * time.Hour)}
	id := newID()
	b.mu.Lock()
	b.sessions[id] = s
	b.mu.Unlock()
	b.setCookie(w, id, s.rexp)
	httpx.WriteJSON(w, http.StatusOK, view(s))
}

func (b *bff) logout(w http.ResponseWriter, r *http.Request) {
	id, s := b.current(r)
	if s != nil {
		if s.refresh != "" {
			rb, _ := json.Marshal(map[string]string{"refresh_token": s.refresh})
			b.call(r, "POST", "/api/logout", "", rb)
		}
		b.mu.Lock()
		delete(b.sessions, id)
		b.mu.Unlock()
	}
	b.setCookie(w, "", time.Unix(0, 0))
	w.WriteHeader(http.StatusNoContent)
}

// fresh: the session's token, renewed (refresh token) when it ends within
// a minute.
func (b *bff) fresh(r *http.Request, s *session) (string, bool) {
	b.mu.Lock()
	tok, refresh, exp := s.token, s.refresh, s.exp
	b.mu.Unlock()
	if refresh == "" || time.Until(exp) > time.Minute {
		return tok, true
	}
	rb, _ := json.Marshal(map[string]string{"refresh_token": refresh})
	st, out, _, err := b.call(r, "POST", "/api/login/refresh", "", rb)
	if err != nil || st != http.StatusOK {
		return "", false
	}
	var res struct {
		Token        string `json:"token"`
		ExpiresIn    int    `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
	}
	if json.Unmarshal(out, &res) != nil || res.Token == "" {
		return "", false
	}
	b.mu.Lock()
	s.token, s.refresh, s.exp = res.Token, res.RefreshToken, time.Now().Add(time.Duration(res.ExpiresIn)*time.Second)
	b.mu.Unlock()
	return res.Token, true
}

// proxy passes /api/orgs/{org}/... of the session's org on to ptorg with
// the session's credential.
func (b *bff) proxy(w http.ResponseWriter, r *http.Request) {
	id, s := b.current(r)
	if s == nil {
		httpx.Error(w, http.StatusUnauthorized, "not logged in")
		return
	}
	if r.PathValue("org") != s.org {
		httpx.Error(w, http.StatusForbidden, "another org")
		return
	}
	if r.Method != http.MethodGet && r.Header.Get("X-Portti-CSRF") == "" {
		httpx.Error(w, http.StatusForbidden, "missing X-Portti-CSRF")
		return
	}
	tok, ok := b.fresh(r, s)
	if !ok {
		b.mu.Lock()
		delete(b.sessions, id)
		b.mu.Unlock()
		httpx.Error(w, http.StatusUnauthorized, "session ended: log in again")
		return
	}
	var body []byte
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		var err error
		if body, err = httpx.ReadAllLimit(w, r, 2<<20); err != nil {
			httpx.Error(w, http.StatusRequestEntityTooLarge, err.Error())
			return
		}
	}
	path := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	st, out, hdr, err := b.call(r, r.Method, path, tok, body)
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptorg did not answer")
		return
	}
	if et := hdr.Get("ETag"); et != "" {
		w.Header().Set("ETag", et)
	}
	if ct := hdr.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(st)
	w.Write(out)
}
