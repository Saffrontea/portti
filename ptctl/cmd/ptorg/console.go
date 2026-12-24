package main

// Org admins (people). They log in through the org BFF (POST /api/login,
// relayed to ptauth, which proves who they are) and get a short console
// token, which the BFF presents on their org's endpoints
// (/api/orgs/{org}/...). ptauth says who; whether that person administers
// the org is the org's say (its admins), checked on every request, so
// taking someone out of the admins takes effect at once. The login also
// opens a console session: POST /api/login/refresh trades its refresh token
// for a fresh console token (until the session ends, ptauth's call), POST
// /api/logout ends it. An org's first admin comes from the operator's
// invitation (POST /api/invite/accept).

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/auth"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

// consoleUser verifies a console token and finds its user (and org).
func (s *server) consoleUser(tok string) (*policy.Org, *policy.User, error) {
	if s.ptauth == nil {
		return nil, nil, errors.New("ptauth is not configured")
	}
	sub, err := s.ptauth.VerifyConsole(tok)
	if err != nil {
		return nil, nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, u := s.pol.UserByID(sub)
	if u == nil {
		return nil, nil, errors.New("no such user")
	}
	return o, u, nil
}

// whoIs: a refused token, as far as it can be told (never the token).
func (s *server) whoIs(tok string) audit.Actor {
	if o, u, err := s.consoleUser(tok); err == nil {
		return audit.Actor{Kind: "console", Org: o.ID, User: u.ID, Name: u.Name}
	}
	if g, ok := s.supportGrantOf(tok); ok {
		return audit.Actor{Kind: "support", Org: g.Org, TokenID: g.ID, Name: g.Operator}
	}
	return audit.Actor{Kind: "unknown", TokenSHA384: apitoken.Fingerprint(tok)}
}

// orgAdmin: who tok is, when it is a console token of an admin of org.
func (s *server) orgAdmin(tok, org string) (audit.Actor, bool) {
	o, u, err := s.consoleUser(tok)
	if err != nil || o.ID != org {
		return audit.Actor{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	cur := s.pol.OrgByID(org)
	if cur == nil || !cur.IsAdmin(cur.UserByID(u.ID)) {
		return audit.Actor{}, false
	}
	return audit.Actor{Kind: "org_admin", Org: org, User: u.ID, Name: u.Name}, true
}

// login: POST /api/login {org_id?, user, password} — a person of an org
// logs in to administer it. user is the name in org_id, or
// "name@<login domain>". Only org admins get a token.
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrgID    string `json:"org_id"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return
	}
	s.mu.RLock()
	var known *policy.Org
	if in.OrgID != "" {
		known = s.pol.OrgByID(in.OrgID)
	}
	var id, org string
	if o, u := s.pol.ResolveLogin(in.User, known); u != nil && (in.OrgID == "" || o.ID == in.OrgID) {
		id, org = u.ID, o.ID
	}
	s.mu.RUnlock()
	login := in.User
	if len(login) > 128 {
		login = login[:128]
	}
	audit.Note(r, "actor", audit.Actor{Kind: "login", Login: login, Org: org})
	if id == "" {
		audit.Note(r, "refused", "no such user")
		id = policy.UnknownLogin // costs ptauth the same, and fails there
	}
	st, b, err := s.ptauth.Do("POST", "/v1/console/token", map[string]string{"grant_type": "password", "user": id, "login": in.User,
		"password": in.Password, "source": "ptorg:" + sourceOf(r)})
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptauth: "+err.Error())
		return
	}
	if st != http.StatusOK {
		if st == http.StatusTooManyRequests {
			audit.Note(r, "refused", "throttled (too many failed attempts)")
			httpx.Error(w, st, "too many failed attempts; try again later")
			return
		}
		if id != policy.UnknownLogin {
			audit.Note(r, "refused", "wrong password")
		}
		httpx.Error(w, http.StatusUnauthorized, "user name or password is incorrect")
		return
	}
	s.consoleReply(w, r, b, "logged in")
}

// sourceOf: where a login comes from — the BFF passes the browser's
// address (X-Portti-Client), else the peer.
func sourceOf(r *http.Request) string {
	if c := r.Header.Get("X-Portti-Client"); c != "" && len(c) <= 64 {
		return c
	}
	return httpx.RemoteHost(r)
}

// consoleReply answers a login or refresh with ptauth's console token, if
// its user (still) administers its org.
func (s *server) consoleReply(w http.ResponseWriter, r *http.Request, b []byte, what string) {
	var res auth.ConsoleResult
	if err := json.Unmarshal(b, &res); err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptauth: "+err.Error())
		return
	}
	s.mu.RLock()
	o, u := s.pol.UserByID(res.User)
	admin := u != nil && o.IsAdmin(u)
	var orgName string
	if o != nil {
		orgName = o.Name
	}
	s.mu.RUnlock()
	if u != nil {
		a := audit.Actor{Kind: "login", Org: o.ID, User: u.ID, Name: u.Name}
		if prev, ok := audit.Noted(r, "actor").(audit.Actor); ok {
			a.Login = prev.Login
		}
		audit.Note(r, "actor", a)
	}
	if !admin {
		audit.Note(r, "refused", "not an admin of the org")
		log.Printf("console: %s %s but administers no org (%s)", res.User, what, httpx.RemoteHost(r))
		if res.RefreshToken != "" {
			s.ptauth.Do("POST", "/v1/console/logout", map[string]string{"refresh_token": res.RefreshToken})
		}
		httpx.Error(w, http.StatusForbidden, "this user is not an admin of the org")
		return
	}
	log.Printf("console: %s (%s) of org %s %s", u.Name, u.ID, o.ID, what)
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"token": res.Token, "expires_in": res.ExpiresIn,
		"refresh_token": res.RefreshToken, "refresh_expires_in": res.RefreshExpiresIn,
		"org_id": o.ID, "org_name": orgName, "user": u.Name, "user_id": u.ID})
}

// refreshLogin: POST /api/login/refresh {refresh_token} — a fresh console
// token from the session (the refresh token rotates).
func (s *server) refreshLogin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return
	}
	st, b, err := s.ptauth.Do("POST", "/v1/console/token", map[string]string{"grant_type": "refresh_token", "refresh_token": in.RefreshToken})
	if err != nil {
		httpx.Error(w, http.StatusBadGateway, "ptauth: "+err.Error())
		return
	}
	if st != http.StatusOK {
		audit.Note(r, "refused", "refresh token expired, spent or revoked")
		httpx.Error(w, http.StatusUnauthorized, "session expired: log in again")
		return
	}
	s.consoleReply(w, r, b, "refreshed")
}

// logout: POST /api/logout {refresh_token} — ends the console session. The
// console token in hand stays valid until it expires (at most ConsoleTTL).
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "actor", audit.Actor{Kind: "session"}) // whoever holds the refresh token: ptorg does not see whose
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return
	}
	if st, _, err := s.ptauth.Do("POST", "/v1/console/logout", map[string]string{"refresh_token": in.RefreshToken}); err != nil || st != http.StatusNoContent {
		httpx.Error(w, http.StatusBadGateway, fmt.Sprintf("ptauth: status %d err %v", st, err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// acceptInvite: POST /api/invite/accept {org_id, code, user, password} —
// the operator's invitation makes its holder the first admin of an org
// that has none: a user of that name (in a group "admins") with that
// password. Refused once the org has an admin, whatever the code.
func (s *server) acceptInvite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		OrgID    string `json:"org_id"`
		Code     string `json:"code"`
		User     string `json:"user"`
		Password string `json:"password"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "actor", audit.Actor{Kind: "login", Login: truncate(in.User, 128), Org: orgIfValid(in.OrgID)})
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth is not configured")
		return
	}
	refuse := func(why string) {
		audit.Note(r, "refused", why)
		httpx.Error(w, http.StatusForbidden, "this invitation is not valid (expired, replaced, or the org has an admin already)")
	}
	if err := s.syncInvites(); err != nil { // a code issued a moment ago
		log.Printf("invites: %v", err)
	}
	s.mu.RLock()
	inv, ok := s.invites[in.OrgID]
	s.mu.RUnlock()
	if !ok || subtle.ConstantTimeCompare([]byte(inv.SHA384), []byte(sha384hex(in.Code))) != 1 {
		refuse("no such invitation")
		return
	}
	if len(in.Password) < 12 {
		httpx.Error(w, http.StatusUnprocessableEntity, "the password needs at least 12 characters")
		return
	}
	// before anything is made: the org has no admin, the name is free
	s.mu.RLock()
	o := s.pol.OrgByID(in.OrgID)
	hasAdmin := o == nil || len(o.Admins.Users) > 0 || len(o.Admins.Groups) > 0
	taken := o != nil && o.User(in.User) != nil
	id := policy.NewUserID()
	for u, _ := s.pol.UserByID(id); u != nil; u, _ = s.pol.UserByID(id) {
		id = policy.NewUserID()
	}
	s.mu.RUnlock()
	if hasAdmin {
		refuse("the org has an admin already")
		return
	}
	if taken || !policy.ValidName(in.User) {
		httpx.Error(w, http.StatusUnprocessableEntity, fmt.Sprintf("user name %q: taken or invalid", in.User))
		return
	}
	// the password first (ptauth keys it by the new id, which names nobody
	// yet), then the user: no admin ever exists without a credential
	if st, b, err := s.ptauth.Do("PUT", "/v1/admin/users/"+id+"/password", map[string]string{"password": in.Password}); err != nil || st != http.StatusNoContent {
		log.Printf("invite: org %s: setting the first admin's password: status %d err %v %s", in.OrgID, st, err, b)
		httpx.Error(w, http.StatusBadGateway, "ptauth could not set the password")
		return
	}
	r.SetPathValue("org", in.OrgID)
	cw := &captureWriter{h: http.Header{}}
	s.changeOrg(cw, r, http.StatusCreated, func(p *policy.Policy, o *policy.Org) (any, int, error) {
		if len(o.Admins.Users) > 0 || len(o.Admins.Groups) > 0 {
			return nil, http.StatusForbidden, errors.New("has an admin")
		}
		if o.User(in.User) != nil {
			return nil, http.StatusConflict, fmt.Errorf("user %q exists", in.User)
		}
		if u, _ := p.UserByID(id); u != nil {
			return nil, http.StatusConflict, errors.New("try again")
		}
		if o.Group("admins") == nil {
			o.Groups = append(o.Groups, policy.Group{ID: policy.NewGroupID(), Name: "admins", Description: "the org's administrators"})
		}
		o.Users = append(o.Users, policy.User{ID: id, Name: in.User, Groups: []string{"admins"}})
		o.Admins = policy.Admins{Groups: []string{"admins"}}
		return map[string]string{"org_id": o.ID, "user": in.User, "user_id": id}, 0, nil
	})
	if cw.status != http.StatusCreated {
		s.forgetUsers([]string{id})
		if cw.status == http.StatusForbidden {
			refuse("the org has an admin already")
			return
		}
		audit.Note(r, "refused", "could not create the user")
		copyCaptured(w, cw)
		return
	}
	audit.Note(r, "actor", audit.Actor{Kind: "login", Login: truncate(in.User, 128), Org: in.OrgID, User: id, Name: in.User})
	log.Printf("invite: org %s: %s (%s) accepted the invitation", in.OrgID, in.User, id)
	copyCaptured(w, cw)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func orgIfValid(id string) string {
	if policy.ValidID(id) {
		return id
	}
	return ""
}

// captureWriter holds an answer to send later (or not).
type captureWriter struct {
	h      http.Header
	status int
	body   []byte
}

func (c *captureWriter) Header() http.Header { return c.h }
func (c *captureWriter) WriteHeader(s int) {
	if c.status == 0 {
		c.status = s
	}
}
func (c *captureWriter) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	c.body = append(c.body, b...)
	return len(b), nil
}

func copyCaptured(w http.ResponseWriter, c *captureWriter) {
	for k, v := range c.h {
		w.Header()[k] = v
	}
	if c.status == 0 {
		c.status = http.StatusOK
	}
	w.WriteHeader(c.status)
	w.Write(c.body)
}
