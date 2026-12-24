package main

// API tokens, managed over the API by global admins: ptctl's own
// (/api/tokens: role admin, a global admin; role agent, a gateway) and, by
// relay, ptauth's (/api/ptauth/tokens: role admin, the control plane; role
// gateway, a ptproxy). Each is issued with a name, shown once, listed with
// who issued it and when it was last used, and revoked at once. The last
// usable admin token is not revoked over the API (that would lock everyone
// out); the host can (`ptctl token delete`, `ptauth token delete`).

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
)

type tokenRequest struct {
	Name      string     `json:"name"`
	Role      string     `json:"role"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// GET /api/tokens
func (s *server) listTokens(w http.ResponseWriter, _ *http.Request) {
	list, err := s.tokens.List()
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"tokens": list, "roles": s.tokens.Roles()})
}

func noteToken(r *http.Request, t apitoken.Token) {
	audit.Note(r, "id", t.ID)
	audit.Note(r, "name", t.Name)
	audit.Note(r, "role", t.Role)
	if t.ExpiresAt != nil {
		audit.Note(r, "expires_at", t.ExpiresAt)
	}
}

// POST /api/tokens {name, role, expires_at?} -> 201 {token, secret}
func (s *server) createToken(w http.ResponseWriter, r *http.Request) {
	var in tokenRequest
	if !httpx.Decode(w, r, &in) {
		return
	}
	t, secret, err := s.tokens.Create(in.Name, in.Role, callerRef(r), in.ExpiresAt, time.Now())
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	noteToken(r, t)
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"token": t, "secret": secret})
}

var errLastAdmin = errors.New("the last usable admin token is not revoked over the API (ptctl token delete on the host)")

// DELETE /api/tokens/{id}
func (s *server) deleteToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apitoken.ValidID(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid token id")
		return
	}
	now := time.Now()
	t, found, err := s.tokens.Delete(id, func(rest []apitoken.Token) error {
		if !apitoken.Usable(rest, tokenAdmin, now) {
			return errLastAdmin
		}
		return nil
	})
	switch {
	case errors.Is(err, errLastAdmin):
		httpx.Error(w, http.StatusConflict, err.Error())
	case err != nil:
		httpx.Error(w, http.StatusInternalServerError, err.Error())
	case !found:
		httpx.Error(w, http.StatusNotFound, "no such token")
	default:
		noteToken(r, t)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"token": t})
	}
}

// relayPtauth passes a token call to ptauth and its answer back.
func (s *server) relayPtauth(w http.ResponseWriter, method, path string, body any) (int, []byte, bool) {
	if s.ptauth == nil {
		httpx.Error(w, http.StatusServiceUnavailable, "ptauth not configured")
		return 0, nil, false
	}
	st, b, err := s.ptauth.Do(method, path, body)
	if err != nil {
		log.Printf("ptauth %s %s: %v", method, path, err)
		httpx.Error(w, http.StatusBadGateway, "ptauth unreachable")
		return 0, nil, false
	}
	return st, b, true
}

func passThrough(w http.ResponseWriter, st int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(st)
	w.Write(b)
}

// GET /api/ptauth/tokens
func (s *server) listPtauthTokens(w http.ResponseWriter, _ *http.Request) {
	if st, b, ok := s.relayPtauth(w, "GET", "/v1/admin/tokens", nil); ok {
		passThrough(w, st, b)
	}
}

// POST /api/ptauth/tokens {name, role, expires_at?} -> 201 {token, secret}
func (s *server) createPtauthToken(w http.ResponseWriter, r *http.Request) {
	var in tokenRequest
	if !httpx.Decode(w, r, &in) {
		return
	}
	body := map[string]any{"name": in.Name, "role": in.Role, "on_behalf_of": "ptctl:" + callerRef(r)}
	if in.ExpiresAt != nil {
		body["expires_at"] = in.ExpiresAt
	}
	st, b, ok := s.relayPtauth(w, "POST", "/v1/admin/tokens", body)
	if !ok {
		return
	}
	var out struct {
		Token apitoken.Token `json:"token"`
	}
	if st == http.StatusCreated && json.Unmarshal(b, &out) == nil {
		noteToken(r, out.Token)
	}
	passThrough(w, st, b)
}

// DELETE /api/ptauth/tokens/{id}
func (s *server) deletePtauthToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !apitoken.ValidID(id) {
		httpx.Error(w, http.StatusBadRequest, "invalid token id")
		return
	}
	st, b, ok := s.relayPtauth(w, "DELETE", "/v1/admin/tokens/"+id, nil)
	if !ok {
		return
	}
	var out struct {
		Token apitoken.Token `json:"token"`
	}
	if st == http.StatusOK && json.Unmarshal(b, &out) == nil {
		noteToken(r, out.Token)
	}
	passThrough(w, st, b)
}

// GET /api/ptauth/throttles: ptauth's login throttles (failed logins per
// channel and per user, and which are blocked).
func (s *server) listPtauthThrottles(w http.ResponseWriter, _ *http.Request) {
	if st, b, ok := s.relayPtauth(w, "GET", "/v1/admin/throttles", nil); ok {
		passThrough(w, st, b)
	}
}

// POST /api/ptauth/throttles/clear {keys} -> {cleared}: lift lockouts.
func (s *server) clearPtauthThrottles(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Keys []string `json:"keys"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	audit.Note(r, "keys", in.Keys)
	st, b, ok := s.relayPtauth(w, "POST", "/v1/admin/throttles/clear", map[string]any{"keys": in.Keys, "on_behalf_of": "ptctl:" + callerRef(r)})
	if ok {
		passThrough(w, st, b)
	}
}
