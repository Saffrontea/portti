// ptauth — portti authentication service.
//
// Proves who someone is and nothing more: gateways (ptproxy) send it the
// credentials a user typed into the login portal, and get back a short-lived
// signed access token bound to the channel the user came over (cnf.chn: a
// WireGuard peer, or a bare IP where the gateway still allows that), plus a
// rotating refresh token.
// Groups and rules stay in the policy (ptctl). Anyone can verify access tokens
// with the public keys from GET /v1/keys.
//
// API
//
//	GET    /v1/keys                               public (JWK set)
//	POST   /v1/login    {method,user,login?,secret,channel,refresh}     gateway
//	  (user: the user's id, or "unknown" for a name that resolves to nobody,
//	  with login = what was typed; see auth.UnknownLogin)
//	POST   /v1/refresh  {refresh_token,channel}                  gateway
//	POST   /v1/logout   {refresh_token}                          gateway
//	POST   /v1/idp/token    {grant_type,user,password|refresh_token,source}   gateway (relayed for clients)
//	POST   /v1/exchange     {subject_token,subject_token_type,channel}        gateway
//	POST   /v1/console/token {grant_type,user,password|refresh_token|subject_token,subject_token_type,source}  org, admin
//	POST   /v1/console/logout {refresh_token}                    org, admin
//	GET    /v1/admin/users                                        org, admin
//	PUT    /v1/admin/users/{name}/password {password}             org, admin
//	POST   /v1/admin/users/{name}/token     -> {token}            org, admin
//	DELETE /v1/admin/users/{name}/credentials/{method}            org, admin
//	POST   /v1/admin/users/{name}/revoke                          org, admin
//	DELETE /v1/admin/users/{name}                                 org, admin
//	GET    /v1/admin/tokens                                       admin
//	POST   /v1/admin/tokens {name,role,expires_at?,on_behalf_of?} -> {token,secret}  admin
//	DELETE /v1/admin/tokens/{id}                                  admin
//	GET    /v1/admin/throttles      -> {throttles}               admin
//	POST   /v1/admin/throttles/clear {keys,on_behalf_of?} -> {cleared}  admin
//
// Who calls is an API token of ptauth's own (internal/apitoken,
// <data>/tokens.json): admin (ptctl, the operator plane: ptauth's tokens, and
// its operators' credentials), org (ptorg, the org plane: the orgs' users'
// credentials and console logins), gateway (each ptproxy: logins of the
// people behind it). Users have a kind (auth.KindOrg, auth.KindOperator),
// set with their first credential: an org token touches org users only,
// an admin token operators only, and a gateway logs in org users only.
// Issue the first admin token on the host with `ptauth token create -role
// admin -name ptctl`, the rest over the API or the same way.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/auth"
)

const maxBody = 8 << 10

type server struct {
	svc    *auth.Service
	tokens *apitoken.Store
}

// Roles of ptauth's API tokens.
const (
	roleAdmin   = "admin"   // the operator plane (ptctl): ptauth's tokens, operators' credentials and console logins
	roleOrg     = "org"     // the org plane (ptorg): org users' credentials and console logins
	roleGateway = "gateway" // a gateway (ptproxy): logins of the people behind it (org users)
)

var roles = []string{roleAdmin, roleOrg, roleGateway}

// kindOf: the kind of user a caller's role manages.
func kindOf(role string) string {
	if role == roleAdmin {
		return auth.KindOperator
	}
	return auth.KindOrg
}

func main() {
	apitoken.Run("/var/db/ptauth", roles)
	listen := flag.String("listen", "10.0.0.3:8443", "listen address")
	dataDir := flag.String("data", "/var/db/ptauth", "data directory (signing key, credentials, sessions)")
	cert := flag.String("tls-cert", "", "TLS certificate (PEM); empty = plain HTTP")
	key := flag.String("tls-key", "", "TLS private key (PEM)")
	accessTTL := flag.Duration("access-ttl", auth.DefaultAccessTTL, "access token lifetime")
	refreshTTL := flag.Duration("refresh-ttl", auth.DefaultRefreshTTL, "session (refresh token) lifetime from login")
	flag.Parse()

	s := &server{}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatal(err)
	}
	var err error
	if s.tokens, err = apitoken.Open(filepath.Join(*dataDir, "tokens.json"), roles...); err != nil {
		log.Fatal(err)
	}
	s.tokens.OnExternal = func(added, removed []apitoken.Token) {
		for _, t := range added {
			log.Printf("tokens: %s (%s, role %s) issued on the host", t.ID, t.Name, t.Role)
		}
		for _, t := range removed {
			log.Printf("tokens: %s (%s, role %s) revoked on the host", t.ID, t.Name, t.Role)
		}
	}
	go s.tokens.FlushEvery(time.Minute, nil, log.Printf)
	sk, err := loadOrCreateKey(filepath.Join(*dataDir, "signing.key"))
	if err != nil {
		log.Fatal(err)
	}
	st, err := auth.OpenStore(filepath.Join(*dataDir, "store.json"))
	if err != nil {
		log.Fatal(err)
	}
	s.svc = auth.NewService(st, auth.NewSigner(sk), auth.NewPassword(st, 0), &auth.Token{Store: st})
	s.svc.AccessTTL, s.svc.RefreshTTL = *accessTTL, *refreshTTL

	hs := &http.Server{Addr: *listen, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	log.Printf("ptauth listening on %s (kid %s, access %s, session %s, tls %v)", *listen, s.svc.Signer.Kid, *accessTTL, *refreshTTL, *cert != "")
	if *cert != "" {
		log.Fatal(hs.ListenAndServeTLS(*cert, *key))
	}
	log.Fatal(hs.ListenAndServe())
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys", s.keys)
	mux.HandleFunc("POST /v1/login", s.need(s.login, roleGateway))
	mux.HandleFunc("POST /v1/refresh", s.need(s.refresh, roleGateway))
	mux.HandleFunc("POST /v1/logout", s.need(s.logout, roleGateway))
	mux.HandleFunc("POST /v1/idp/token", s.need(s.idpToken, roleGateway))
	mux.HandleFunc("POST /v1/exchange", s.need(s.exchange, roleGateway))
	mux.HandleFunc("POST /v1/console/token", s.need(s.consoleToken, roleOrg, roleAdmin))
	mux.HandleFunc("POST /v1/console/logout", s.need(s.consoleLogout, roleOrg, roleAdmin))
	mux.HandleFunc("GET /v1/admin/users", s.need(s.listUsers, roleOrg, roleAdmin))
	mux.HandleFunc("PUT /v1/admin/users/{name}/password", s.need(s.setPassword, roleOrg, roleAdmin))
	mux.HandleFunc("POST /v1/admin/users/{name}/token", s.need(s.newToken, roleOrg, roleAdmin))
	mux.HandleFunc("DELETE /v1/admin/users/{name}/credentials/{method}", s.need(s.deleteCredential, roleOrg, roleAdmin))
	mux.HandleFunc("POST /v1/admin/users/{name}/revoke", s.need(s.revoke, roleOrg, roleAdmin))
	mux.HandleFunc("DELETE /v1/admin/users/{name}", s.need(s.deleteUser, roleOrg, roleAdmin))
	mux.HandleFunc("GET /v1/admin/tokens", s.need(s.listTokens, roleAdmin))
	mux.HandleFunc("POST /v1/admin/tokens", s.need(s.createToken, roleAdmin))
	mux.HandleFunc("DELETE /v1/admin/tokens/{id}", s.need(s.deleteToken, roleAdmin))
	mux.HandleFunc("GET /v1/admin/throttles", s.need(s.listThrottles, roleAdmin))
	mux.HandleFunc("POST /v1/admin/throttles/clear", s.need(s.clearThrottles, roleAdmin))
	return mux
}

// ---- helpers ----

func loadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
		log.Printf("generated signing key %s", path)
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ek, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s: not an Ed25519 key", path)
	}
	return ek, nil
}

type callerKey struct{}

// need lets through callers with an API token of one of roles.
func (s *server) need(h http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			httpError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		tok, err := s.tokens.Verify(strings.TrimSpace(t), time.Now())
		if err == nil && !slices.Contains(roles, tok.Role) {
			err = fmt.Errorf("role %s, not %s", tok.Role, strings.Join(roles, " or "))
		}
		if err != nil {
			who := tok.ID
			if who == "" {
				who = "fp:" + apitoken.Fingerprint(strings.TrimSpace(t))
			}
			log.Printf("refused %s %s from %s: token %s: %v", r.Method, r.URL.Path, r.RemoteAddr, who, err)
			httpError(w, http.StatusForbidden, "token not allowed here")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, tok)))
	}
}

func caller(r *http.Request) apitoken.Token {
	t, _ := r.Context().Value(callerKey{}).(apitoken.Token)
	return t
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		httpError(w, http.StatusBadRequest, "bad JSON: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func httpError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func authError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrDenied):
		httpError(w, http.StatusUnauthorized, err.Error())
	case errors.Is(err, auth.ErrThrottled):
		w.Header().Set("Retry-After", "300")
		httpError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, auth.ErrMethod), errors.Is(err, auth.ErrTokenType):
		httpError(w, http.StatusBadRequest, err.Error())
	default:
		log.Printf("auth error: %v", err)
		httpError(w, http.StatusInternalServerError, "internal error")
	}
}

// ---- public / gateway ----

func (s *server) keys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"keys": []auth.JWK{s.svc.Signer.JWK()}})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method  string `json:"method"`
		User    string `json:"user"`
		Login   string `json:"login"` // what was typed (throttling), when user is UnknownLogin
		Secret  string `json:"secret"`
		Channel string `json:"channel"`
		Refresh bool   `json:"refresh"`
	}
	if !decode(w, r, &in) {
		return
	}
	if _, err := auth.ParseChannel(in.Channel); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	in.User, in.Login = s.ofKind(in.User, in.Login, auth.KindOrg)
	res, err := s.svc.Login(ctx, in.Method, in.User, in.Login, in.Secret, in.Channel, in.Refresh)
	if err != nil {
		log.Printf("login %s user=%q login=%q channel=%s: %v", in.Method, in.User, in.Login, in.Channel, err)
		authError(w, err)
		return
	}
	log.Printf("login %s user=%q channel=%s ok", in.Method, res.User, in.Channel)
	writeJSON(w, http.StatusOK, res)
}

func (s *server) refresh(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
		Channel      string `json:"channel"`
	}
	if !decode(w, r, &in) {
		return
	}
	if _, err := auth.ParseChannel(in.Channel); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.svc.Refresh(in.RefreshToken, in.Channel)
	if err != nil {
		authError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.svc.Logout(in.RefreshToken); err != nil {
		authError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// idpToken: the native IdP's token endpoint for clients (relayed by a
// gateway, which passes what it knows about the requester as source).
// consoleToken: a person logging in to ptctl's admin API (ptctl relays).
// grant_type password (user = id; opens a console session), refresh_token
// (the session's), or token-exchange (an IdP's subject token; no session).
func (s *server) consoleToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GrantType        string `json:"grant_type"`
		User             string `json:"user"`
		Login            string `json:"login"`
		Password         string `json:"password"`
		RefreshToken     string `json:"refresh_token"`
		SubjectToken     string `json:"subject_token"`
		SubjectTokenType string `json:"subject_token_type"`
		Source           string `json:"source"`
	}
	if !decode(w, r, &in) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var res *auth.ConsoleResult
	var err error
	kind := kindOf(caller(r).Role)
	switch in.GrantType {
	case "password":
		in.User, in.Login = s.ofKind(in.User, in.Login, kind)
		res, err = s.svc.ConsoleLogin(ctx, "password", in.User, in.Login, in.Password, in.Source)
	case "refresh_token":
		res, err = s.svc.ConsoleRefresh(in.RefreshToken)
	case auth.GrantTokenExchange:
		res, err = s.svc.ConsoleExchange(ctx, in.SubjectToken, in.SubjectTokenType, in.Source)
	default:
		httpError(w, http.StatusBadRequest, "grant_type must be password, refresh_token or "+auth.GrantTokenExchange)
		return
	}
	if err == nil && s.svc.Store.Kind(res.User) != kind {
		// a session or subject of the other plane's user: not this caller's
		if res.RefreshToken != "" {
			s.svc.ConsoleLogout(res.RefreshToken)
		}
		res, err = nil, auth.ErrDenied
	}
	if err != nil {
		log.Printf("console %s user=%q login=%q source=%s: %v", in.GrantType, in.User, in.Login, in.Source, err)
		authError(w, err)
		return
	}
	log.Printf("console %s user=%q ok", in.GrantType, res.User)
	writeJSON(w, http.StatusOK, res)
}

// consoleLogout ends a console session (ptctl relays the console's logout).
func (s *server) consoleLogout(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if !decode(w, r, &in) {
		return
	}
	if err := s.svc.ConsoleLogout(in.RefreshToken); err != nil {
		authError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) idpToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		GrantType    string `json:"grant_type"`
		User         string `json:"user"`
		Login        string `json:"login"`
		Password     string `json:"password"`
		RefreshToken string `json:"refresh_token"`
		Source       string `json:"source"`
	}
	if !decode(w, r, &in) {
		return
	}
	var res *auth.IdPResult
	var err error
	switch in.GrantType {
	case "password":
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		in.User, in.Login = s.ofKind(in.User, in.Login, auth.KindOrg)
		res, err = s.svc.IdPLogin(ctx, "password", in.User, in.Login, in.Password, in.Source)
	case "refresh_token":
		res, err = s.svc.IdPRefresh(in.RefreshToken)
	default:
		httpError(w, http.StatusBadRequest, "grant_type must be password or refresh_token")
		return
	}
	if err != nil {
		log.Printf("idp %s user=%q login=%q source=%s: %v", in.GrantType, in.User, in.Login, in.Source, err)
		authError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *server) exchange(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SubjectToken     string `json:"subject_token"`
		SubjectTokenType string `json:"subject_token_type"`
		Channel          string `json:"channel"`
	}
	if !decode(w, r, &in) {
		return
	}
	if _, err := auth.ParseChannel(in.Channel); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := s.svc.Exchange(ctx, in.SubjectToken, in.SubjectTokenType, in.Channel)
	if err != nil {
		log.Printf("exchange type=%s channel=%s: %v", in.SubjectTokenType, in.Channel, err)
		authError(w, err)
		return
	}
	log.Printf("exchange user=%q channel=%s ok", res.User, in.Channel)
	writeJSON(w, http.StatusOK, res)
}

// ---- admin ----

// ofKind: the user a login names, if it is of kind; else UnknownLogin
// (with what was typed), which costs the same and fails.
func (s *server) ofKind(user, login, kind string) (string, string) {
	if user == auth.UnknownLogin || s.svc.Store.Kind(user) == kind {
		return user, login
	}
	if login == "" {
		login = user
	}
	return auth.UnknownLogin, login
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"users": s.svc.Store.Users(time.Now(), kindOf(caller(r).Role)), "methods": s.svc.Methods()})
}

// name: the path's user, if the caller may touch it (one of its kind, or
// one with no credentials yet).
func (s *server) name(w http.ResponseWriter, r *http.Request) (string, bool) {
	n := r.PathValue("name")
	if !auth.ValidName(n) {
		httpError(w, http.StatusBadRequest, "invalid user name")
		return "", false
	}
	if k := s.svc.Store.Kind(n); k != "" && k != kindOf(caller(r).Role) {
		log.Printf("refused %s %s: token %s (role %s) and a user of kind %s", r.Method, r.URL.Path, caller(r).ID, caller(r).Role, k)
		httpError(w, http.StatusForbidden, auth.ErrOtherKind.Error())
		return "", false
	}
	return n, true
}

func (s *server) enroll(w http.ResponseWriter, r *http.Request, user, method, secret string) bool {
	b, ok := s.svc.Backend(method)
	e, ok2 := b.(auth.Enroller)
	if !ok || !ok2 {
		httpError(w, http.StatusBadRequest, "method "+method+" has no local credentials")
		return false
	}
	c, err := e.Enroll(secret)
	if err != nil {
		httpError(w, http.StatusUnprocessableEntity, err.Error())
		return false
	}
	if err := s.svc.Store.SetCredential(user, kindOf(caller(r).Role), method, c); err != nil {
		if errors.Is(err, auth.ErrOtherKind) {
			httpError(w, http.StatusForbidden, err.Error())
			return false
		}
		authError(w, err)
		return false
	}
	return true
}

func (s *server) setPassword(w http.ResponseWriter, r *http.Request) {
	n, ok := s.name(w, r)
	if !ok {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !decode(w, r, &in) || !s.enroll(w, r, n, "password", in.Password) {
		return
	}
	log.Printf("admin: password set for %q", n)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) newToken(w http.ResponseWriter, r *http.Request) {
	n, ok := s.name(w, r)
	if !ok {
		return
	}
	t := auth.NewToken()
	if !s.enroll(w, r, n, "token", t) {
		return
	}
	log.Printf("admin: token issued for %q", n)
	writeJSON(w, http.StatusOK, map[string]string{"user": n, "token": t})
}

func (s *server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	n, ok := s.name(w, r)
	if !ok {
		return
	}
	found, err := s.svc.Store.DeleteCredential(n, r.PathValue("method"))
	if err != nil {
		authError(w, err)
		return
	}
	if !found {
		httpError(w, http.StatusNotFound, "no such credential")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) revoke(w http.ResponseWriter, r *http.Request) {
	n, ok := s.name(w, r)
	if !ok {
		return
	}
	c, err := s.svc.Store.Revoke(n)
	if err != nil {
		authError(w, err)
		return
	}
	log.Printf("admin: revoked %d session(s) of %q", c, n)
	writeJSON(w, http.StatusOK, map[string]int{"revoked": c})
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request) {
	n, ok := s.name(w, r)
	if !ok {
		return
	}
	found, err := s.svc.Store.DeleteUser(n)
	if err != nil {
		authError(w, err)
		return
	}
	if !found {
		httpError(w, http.StatusNotFound, "no such user")
		return
	}
	log.Printf("admin: deleted %q", n)
	w.WriteHeader(http.StatusNoContent)
}

// ---- login throttles ----

// listThrottles: the keys with failed logins inside the window (whether each
// is blocked, and until when). Operators only: keys name channels and users.
func (s *server) listThrottles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"throttles": s.svc.Throttles()})
}

// clearThrottles lifts lockouts: the failures of the given keys are forgotten.
func (s *server) clearThrottles(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keys       []string `json:"keys"`
		OnBehalfOf string   `json:"on_behalf_of"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.Keys) == 0 || len(in.Keys) > 256 {
		httpError(w, http.StatusBadRequest, "keys: 1 to 256")
		return
	}
	// keys as GET /v1/admin/throttles lists them (chn:, src:, user:, typed:); one that has no
	// failures is ignored. Only the shape is checked here: the kinds belong to internal/auth.
	for _, k := range in.Keys {
		if len(k) == 0 || len(k) > 160 || strings.IndexFunc(k, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
			httpError(w, http.StatusBadRequest, "keys: printable ASCII, 1 to 160 characters")
			return
		}
	}
	if len(in.OnBehalfOf) > 96 {
		httpError(w, http.StatusBadRequest, "on_behalf_of: at most 96 characters")
		return
	}
	by := "token:" + caller(r).ID
	if in.OnBehalfOf != "" {
		by = in.OnBehalfOf + " via " + by
	}
	cleared := s.svc.ClearThrottles(in.Keys)
	log.Printf("admin: login throttles cleared by %s: %q", by, cleared)
	writeJSON(w, http.StatusOK, map[string]any{"cleared": cleared})
}

// ---- tokens ----

func (s *server) listTokens(w http.ResponseWriter, _ *http.Request) {
	list, err := s.tokens.List()
	if err != nil {
		log.Printf("tokens: %v", err)
		httpError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": list, "roles": s.tokens.Roles()})
}

// createToken issues a token. on_behalf_of: who asked the caller (ptctl
// names the person or token behind the call), kept in created_by.
func (s *server) createToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name       string     `json:"name"`
		Role       string     `json:"role"`
		ExpiresAt  *time.Time `json:"expires_at"`
		OnBehalfOf string     `json:"on_behalf_of"`
	}
	if !decode(w, r, &in) {
		return
	}
	by := "token:" + caller(r).ID
	if in.OnBehalfOf != "" {
		if len(in.OnBehalfOf) > 96 {
			httpError(w, http.StatusBadRequest, "on_behalf_of: at most 96 characters")
			return
		}
		by = in.OnBehalfOf + " via " + by
	}
	t, secret, err := s.tokens.Create(in.Name, in.Role, by, in.ExpiresAt, time.Now())
	if err != nil {
		httpError(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	log.Printf("tokens: %s (%s, role %s) issued by %s", t.ID, t.Name, t.Role, by)
	writeJSON(w, http.StatusCreated, map[string]any{"token": t, "secret": secret})
}

// deleteToken revokes a token, not the last admin one (ptctl would be locked
// out; the host can still do it: ptauth token delete).
func (s *server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apitoken.ValidID(id) {
		httpError(w, http.StatusBadRequest, "invalid token id")
		return
	}
	now := time.Now()
	t, found, err := s.tokens.Delete(id, func(rest []apitoken.Token) error {
		if !apitoken.Usable(rest, roleAdmin, now) {
			return errLastAdmin
		}
		return nil
	})
	switch {
	case errors.Is(err, errLastAdmin):
		httpError(w, http.StatusConflict, err.Error())
		return
	case err != nil:
		log.Printf("tokens: %v", err)
		httpError(w, http.StatusInternalServerError, "internal error")
		return
	case !found:
		httpError(w, http.StatusNotFound, "no such token")
		return
	}
	log.Printf("tokens: %s (%s, role %s) revoked by token:%s", t.ID, t.Name, t.Role, caller(r).ID)
	writeJSON(w, http.StatusOK, map[string]any{"token": t})
}

var errLastAdmin = errors.New("the last usable admin token is not revoked over the API (ptauth token delete on the host)")
