package main

// Operators (people) of the operator plane. Each is a ptauth user of kind
// operator (ptctl's ptauth token, role admin, can touch no other kind); ptctl
// keeps the directory (<data>/operators.json: id, name, who added them).
//
//   - An operator joins by invitation: an operator or an admin API token
//     names them (POST /api/operators/invite {name}) and hands the one-time
//     code over; they choose their password (POST /api/operators/accept). The
//     first one is invited with an admin API token issued on the host
//     (`ptctl token create -role admin`): no special credential.
//   - They log in at the operator console (POST /api/login {user,
//     password}): ptauth proves who; ptctl keeps the console session (token
//     and refresh token) in memory under a random id the browser gets as an
//     HttpOnly, SameSite=Strict cookie, and renews it. A change also needs
//     the X-Portti-CSRF header. POST /api/logout ends it.
//   - Every call is audited under the person (actor kind "operator").
//
// API tokens stay, for machines and scripts.

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/auth"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

const (
	sessionCookie     = "ptctl_session"
	operatorInviteTTL = 24 * time.Hour
)

type operator struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

type operatorInvite struct {
	Name      string    `json:"name"`
	SHA384    string    `json:"sha384"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedBy string    `json:"created_by"`
}

type operatorsFile struct {
	Operators []operator       `json:"operators"`
	Invites   []operatorInvite `json:"invites"`
}

// operatorSession: one browser's login.
type operatorSession struct {
	op      operator
	token   string
	refresh string
	exp     time.Time
	rexp    time.Time
}

type operators struct {
	path string

	mu       sync.Mutex
	d        operatorsFile
	sessions map[string]*operatorSession // session id -> (memory only: a restart logs everyone out)
}

func openOperators(path string) (*operators, error) {
	o := &operators{path: path, sessions: map[string]*operatorSession{}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &o.d); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return o, nil
}

// saveLocked. Caller holds o.mu.
func (o *operators) saveLocked() error {
	inv := o.d.Invites[:0]
	for _, i := range o.d.Invites {
		if time.Now().Before(i.ExpiresAt) {
			inv = append(inv, i)
		}
	}
	o.d.Invites = inv
	b, _ := json.MarshalIndent(o.d, "", "  ")
	return httpx.WriteAtomic(o.path, b, 0o600)
}

func (o *operators) byName(name string) *operator {
	for i := range o.d.Operators {
		if o.d.Operators[i].Name == name {
			return &o.d.Operators[i]
		}
	}
	return nil
}

func (o *operators) byID(id string) *operator {
	for i := range o.d.Operators {
		if o.d.Operators[i].ID == id {
			return &o.d.Operators[i]
		}
	}
	return nil
}

func operatorActor(op operator) audit.Actor {
	return audit.Actor{Kind: "operator", User: op.ID, Name: op.Name}
}

// callerRef: who made a call, as "created_by" fields keep it.
func callerRef(r *http.Request) string {
	a := audit.Caller(r)
	if a.Kind == "operator" {
		return "operator:" + a.User
	}
	return "token:" + a.TokenID
}

func sha384Hex(s string) string {
	h := sha512.Sum384([]byte(s))
	return hex.EncodeToString(h[:])
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---- the session cookie ----

// sessionOf: the operator a request's cookie stands for (renewing the
// console token when it ends within a minute); nil = none.
func (s *server) sessionOf(r *http.Request) (string, *operatorSession) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || s.ops == nil {
		return "", nil
	}
	s.ops.mu.Lock()
	ss := s.ops.sessions[c.Value]
	if ss == nil || time.Now().After(ss.rexp) || s.ops.byID(ss.op.ID) == nil {
		delete(s.ops.sessions, c.Value)
		s.ops.mu.Unlock()
		return "", nil
	}
	refresh, exp := ss.refresh, ss.exp
	s.ops.mu.Unlock()
	if time.Until(exp) > time.Minute {
		return c.Value, ss
	}
	// renew (the refresh token rotates)
	res, err := s.consoleCall(map[string]string{"grant_type": "refresh_token", "refresh_token": refresh})
	s.ops.mu.Lock()
	defer s.ops.mu.Unlock()
	if err != nil || res.User != ss.op.ID {
		delete(s.ops.sessions, c.Value)
		return "", nil
	}
	ss.token, ss.refresh = res.Token, res.RefreshToken
	ss.exp = time.Now().Add(time.Duration(res.ExpiresIn) * time.Second)
	return c.Value, ss
}

func (s *server) setSessionCookie(w http.ResponseWriter, id string, until time.Time) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: id, Path: "/", HttpOnly: true, Secure: s.secureCookies,
		SameSite: http.SameSiteStrictMode, Expires: until})
}

// consoleCall asks ptauth for a console token (password or refresh grant).
func (s *server) consoleCall(body map[string]string) (*auth.ConsoleResult, error) {
	if s.ptauth == nil {
		return nil, errors.New("ptauth is not configured")
	}
	st, b, err := s.ptauth.Do("POST", "/v1/console/token", body)
	if err != nil {
		return nil, err
	}
	if st == http.StatusTooManyRequests {
		return nil, errThrottled
	}
	if st != http.StatusOK {
		return nil, errLogin
	}
	var res auth.ConsoleResult
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

var (
	errLogin     = errors.New("user name or password is incorrect")
	errThrottled = errors.New("too many failed attempts; try again later")
)

// ---- login ----

// login: POST /api/login {user, password} -> {user, id} and the cookie.
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	login := in.User
	if len(login) > 128 {
		login = login[:128]
	}
	audit.Note(r, "actor", audit.Actor{Kind: "login", Login: login})
	s.ops.mu.Lock()
	id := policy.UnknownLogin // costs ptauth the same, and fails there
	if op := s.ops.byName(strings.TrimSpace(in.User)); op != nil {
		id = op.ID
	} else {
		audit.Note(r, "refused", "no such operator")
	}
	s.ops.mu.Unlock()
	res, err := s.consoleCall(map[string]string{"grant_type": "password", "user": id, "login": in.User, "password": in.Password,
		"source": "ptctl:" + httpx.RemoteHost(r)})
	switch {
	case errors.Is(err, errThrottled):
		audit.Note(r, "refused", "throttled (too many failed attempts)")
		httpx.Error(w, http.StatusTooManyRequests, err.Error())
		return
	case errors.Is(err, errLogin):
		if id != policy.UnknownLogin {
			audit.Note(r, "refused", "wrong password")
		}
		httpx.Error(w, http.StatusUnauthorized, errLogin.Error())
		return
	case err != nil:
		httpx.Error(w, http.StatusBadGateway, "ptauth: "+err.Error())
		return
	}
	s.ops.mu.Lock()
	op := s.ops.byID(res.User)
	if op == nil { // removed meanwhile
		s.ops.mu.Unlock()
		s.ptauth.Do("POST", "/v1/console/logout", map[string]string{"refresh_token": res.RefreshToken})
		httpx.Error(w, http.StatusUnauthorized, errLogin.Error())
		return
	}
	now := time.Now()
	sid := randomHex(32)
	ss := &operatorSession{op: *op, token: res.Token, refresh: res.RefreshToken,
		exp: now.Add(time.Duration(res.ExpiresIn) * time.Second), rexp: now.Add(time.Duration(res.RefreshExpiresIn) * time.Second)}
	s.ops.sessions[sid] = ss
	s.ops.mu.Unlock()
	a := operatorActor(*op)
	a.Kind, a.Login = "login", login
	audit.Note(r, "actor", a)
	s.setSessionCookie(w, sid, ss.rexp)
	log.Printf("operator %s (%s) logged in from %s", op.Name, op.ID, httpx.RemoteHost(r))
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": op.Name, "id": op.ID, "ends_at": ss.rexp.UTC()})
}

// logout: POST /api/logout — ends the session here and at ptauth.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Portti-CSRF") == "" {
		httpx.Error(w, http.StatusForbidden, "missing X-Portti-CSRF")
		return
	}
	sid, ss := s.sessionOf(r)
	if ss != nil {
		audit.Note(r, "actor", operatorActor(ss.op))
		s.ops.mu.Lock()
		delete(s.ops.sessions, sid)
		s.ops.mu.Unlock()
		s.ptauth.Do("POST", "/v1/console/logout", map[string]string{"refresh_token": ss.refresh})
	} else {
		audit.Note(r, "actor", audit.Actor{Kind: "session"})
	}
	s.setSessionCookie(w, "", time.Unix(0, 0))
	w.WriteHeader(http.StatusNoContent)
}

// whoami: GET /api/session.
func (s *server) whoami(w http.ResponseWriter, r *http.Request) {
	_, ss := s.sessionOf(r)
	if ss == nil {
		httpx.Error(w, http.StatusUnauthorized, "not logged in")
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": ss.op.Name, "id": ss.op.ID, "ends_at": ss.rexp.UTC()})
}

// ---- the directory ----

// listOperators: GET /api/operators (with their ptauth credentials and sessions).
func (s *server) listOperators(w http.ResponseWriter, r *http.Request) {
	type view struct {
		operator
		Methods  []string `json:"methods"`
		Sessions int      `json:"sessions"`
	}
	s.ops.mu.Lock()
	out := []view{}
	for _, op := range s.ops.d.Operators {
		out = append(out, view{operator: op, Methods: []string{}})
	}
	invites := []map[string]any{}
	for _, i := range s.ops.d.Invites {
		if time.Now().Before(i.ExpiresAt) {
			invites = append(invites, map[string]any{"name": i.Name, "expires_at": i.ExpiresAt, "created_by": i.CreatedBy})
		}
	}
	s.ops.mu.Unlock()
	if s.ptauth != nil {
		var z struct {
			Users []struct {
				Name     string   `json:"name"`
				Methods  []string `json:"methods"`
				Sessions int      `json:"sessions"`
			} `json:"users"`
		}
		if st, b, err := s.ptauth.Do("GET", "/v1/admin/users", nil); err == nil && st == 200 && json.Unmarshal(b, &z) == nil {
			for _, zu := range z.Users {
				for i := range out {
					if out[i].ID == zu.Name {
						out[i].Methods, out[i].Sessions = zu.Methods, zu.Sessions
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"operators": out, "invites": invites})
}

// inviteOperator: POST /api/operators/invite {name} -> {code, expires_at}
// (shown once; replaces an open invitation for that name).
func (s *server) inviteOperator(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	audit.Note(r, "name", in.Name)
	if !policy.ValidName(in.Name) {
		httpx.Error(w, http.StatusUnprocessableEntity, "name: lower-case letters, digits, . _ - (up to 32)")
		return
	}
	code := "zop_" + randomHex(20)
	inv := operatorInvite{Name: in.Name, SHA384: sha384Hex(code), ExpiresAt: time.Now().Add(operatorInviteTTL).UTC().Truncate(time.Second), CreatedBy: callerRef(r)}
	s.ops.mu.Lock()
	defer s.ops.mu.Unlock()
	if s.ops.byName(in.Name) != nil {
		httpx.Error(w, http.StatusConflict, fmt.Sprintf("operator %q exists", in.Name))
		return
	}
	keep := []operatorInvite{}
	for _, i := range s.ops.d.Invites {
		if i.Name != in.Name {
			keep = append(keep, i)
		}
	}
	s.ops.d.Invites = append(keep, inv)
	if err := s.ops.saveLocked(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	audit.Note(r, "expires_at", inv.ExpiresAt) // the code itself is never recorded
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"name": in.Name, "code": code, "expires_at": inv.ExpiresAt})
}

// acceptOperator: POST /api/operators/accept {name, code, password} — the
// invitation (the code is the credential) becomes an operator with that
// password.
func (s *server) acceptOperator(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "actor", audit.Actor{Kind: "login", Login: truncateStr(in.Name, 128)})
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return
	}
	refuse := func(why string) {
		audit.Note(r, "refused", why)
		httpx.Error(w, http.StatusForbidden, "this invitation is not valid (expired, replaced or used)")
	}
	s.ops.mu.Lock()
	var inv *operatorInvite
	for i := range s.ops.d.Invites {
		x := &s.ops.d.Invites[i]
		if x.Name == in.Name && time.Now().Before(x.ExpiresAt) && subtle.ConstantTimeCompare([]byte(x.SHA384), []byte(sha384Hex(in.Code))) == 1 {
			inv = x
		}
	}
	taken := s.ops.byName(in.Name) != nil
	s.ops.mu.Unlock()
	if inv == nil || taken {
		refuse("no such invitation")
		return
	}
	if len(in.Password) < 12 {
		httpx.Error(w, http.StatusUnprocessableEntity, "the password needs at least 12 characters")
		return
	}
	id := policy.NewUserID()
	// the password first (ptauth makes the id an operator), then the directory
	if st, b, err := s.ptauth.Do("PUT", "/v1/admin/users/"+id+"/password", map[string]string{"password": in.Password}); err != nil || st != http.StatusNoContent {
		log.Printf("operators: setting %s's password: status %d err %v %s", in.Name, st, err, b)
		httpx.Error(w, http.StatusBadGateway, "ptauth could not set the password")
		return
	}
	s.ops.mu.Lock()
	defer s.ops.mu.Unlock()
	if s.ops.byName(in.Name) != nil { // accepted twice at once
		go s.ptauth.Do("DELETE", "/v1/admin/users/"+id, nil)
		refuse("used meanwhile")
		return
	}
	op := operator{ID: id, Name: in.Name, CreatedAt: time.Now().UTC().Truncate(time.Second), CreatedBy: inv.CreatedBy}
	s.ops.d.Operators = append(s.ops.d.Operators, op)
	keep := []operatorInvite{}
	for _, i := range s.ops.d.Invites {
		if i.Name != in.Name {
			keep = append(keep, i)
		}
	}
	s.ops.d.Invites = keep
	if err := s.ops.saveLocked(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	a := operatorActor(op)
	a.Kind = "login"
	audit.Note(r, "actor", a)
	log.Printf("operators: %s (%s) joined (invited by %s)", op.Name, op.ID, inv.CreatedBy)
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"name": op.Name, "id": op.ID})
}

func truncateStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// deleteOperator: DELETE /api/operators/{id} — out of the directory, their
// credentials and sessions out of ptauth, their console sessions here end.
func (s *server) deleteOperator(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.ops.mu.Lock()
	op := s.ops.byID(id)
	if op == nil {
		s.ops.mu.Unlock()
		httpx.Error(w, http.StatusNotFound, "no such operator")
		return
	}
	audit.Note(r, "name", op.Name)
	keep := []operator{}
	for _, o := range s.ops.d.Operators {
		if o.ID != id {
			keep = append(keep, o)
		}
	}
	s.ops.d.Operators = keep
	for sid, ss := range s.ops.sessions {
		if ss.op.ID == id {
			delete(s.ops.sessions, sid)
		}
	}
	err := s.ops.saveLocked()
	s.ops.mu.Unlock()
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.ptauth != nil {
		if st, _, err := s.ptauth.Do("DELETE", "/v1/admin/users/"+id, nil); err != nil || (st != 204 && st != 404) {
			log.Printf("ptauth: delete operator %s: status %d err %v", id, st, err)
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// ensure the data dir path is used (operators.json beside tokens.json)
func operatorsPath(dataDir string) string { return filepath.Join(dataDir, "operators.json") }

// withdrawInvite: DELETE /api/operators/invites/{name} — an open
// invitation no longer works.
func (s *server) withdrawInvite(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s.ops.mu.Lock()
	defer s.ops.mu.Unlock()
	keep := []operatorInvite{}
	found := false
	for _, i := range s.ops.d.Invites {
		if i.Name == name {
			found = true
			continue
		}
		keep = append(keep, i)
	}
	if !found {
		httpx.Error(w, http.StatusNotFound, "no open invitation for "+name)
		return
	}
	s.ops.d.Invites = keep
	if err := s.ops.saveLocked(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
