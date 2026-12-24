package main

// Support access (docs/org-plane.md): none by default. An admin of the org
// grants it for a while (at most a day) to someone named in the grant (an
// operator, by name or ticket): ptorg makes a grant token, shown once to the
// admin, who hands it over. With it, its holder reads what an admin of the
// org reads (the org's view, read only: no change, no credential, no
// enrollment code) until it expires or the org revokes it. Granting,
// revoking and every read under a grant are in the org's audit log.

import (
	"crypto/rand"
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
	"time"

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/httpx"
)

const maxSupport = 24 * time.Hour

type supportGrant struct {
	ID        string    `json:"id"`
	Org       string    `json:"org"`
	Operator  string    `json:"operator"` // who it is for, as the admin named them
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"` // the admin's user id
	SHA384    string    `json:"sha384"`
}

func supportPath(dir string) string { return filepath.Join(dir, "support.json") }

// loadSupport reads an org's grants (expired ones dropped). Caller holds s.supMu.
func (s *server) loadSupportLocked(org, dir string) error {
	b, err := os.ReadFile(supportPath(dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []supportGrant
	if err := json.Unmarshal(b, &list); err != nil {
		return fmt.Errorf("org %s support grants: %w", org, err)
	}
	for _, g := range list {
		if time.Now().Before(g.ExpiresAt) && g.Org == org {
			s.supports[g.SHA384] = g
		}
	}
	return nil
}

// saveSupportLocked writes an org's grants. Caller holds s.supMu.
func (s *server) saveSupportLocked(org, dir string) error {
	list := []supportGrant{}
	for _, g := range s.supports {
		if g.Org == org && time.Now().Before(g.ExpiresAt) {
			list = append(list, g)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt.Before(list[j].CreatedAt) })
	b, _ := json.MarshalIndent(list, "", "  ")
	return httpx.WriteAtomic(supportPath(dir), b, 0o600)
}

func (s *server) orgDir(org string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.orgs[org]
	if st == nil {
		return "", false
	}
	return st.dir, true
}

// supportGrantOf: the live grant a token is (any org).
func (s *server) supportGrantOf(tok string) (supportGrant, bool) {
	if !strings.HasPrefix(tok, "zsup_") {
		return supportGrant{}, false
	}
	s.supMu.Lock()
	defer s.supMu.Unlock()
	g, ok := s.supports[sha384hex(tok)]
	if !ok || !time.Now().Before(g.ExpiresAt) {
		return supportGrant{}, false
	}
	return g, true
}

// supportSession: who tok is, when it is a live grant of org.
func (s *server) supportSession(tok, org string) (audit.Actor, bool) {
	g, ok := s.supportGrantOf(tok)
	if !ok || g.Org != org {
		return audit.Actor{}, false
	}
	return audit.Actor{Kind: "support", Org: org, TokenID: g.ID, Name: g.Operator}, true
}

// recordSupportRead: a read under a support grant is recorded (an admin's
// reads are not).
func (s *server) recordSupportRead(who audit.Actor, r *http.Request) {
	l := s.rec.LogFor(who.Org)
	if l == nil {
		return
	}
	rec := audit.Record{Time: time.Now().UTC(), Actor: who, From: httpx.RemoteHost(r), Org: who.Org, Action: r.Pattern}
	if q := r.URL.RawQuery; q != "" {
		rec.Detail = map[string]any{"query": truncate(q, 256)}
	}
	if err := l.Append(rec); err != nil {
		log.Printf("audit: support read in %s not recorded: %v", who.Org, err)
	}
}

// listSupport: GET /api/orgs/{org}/support — the live grants (no tokens).
func (s *server) listSupport(w http.ResponseWriter, r *http.Request) {
	org := r.PathValue("org")
	s.supMu.Lock()
	out := []supportGrant{}
	for _, g := range s.supports {
		if g.Org == org && time.Now().Before(g.ExpiresAt) {
			g.SHA384 = ""
			out = append(out, g)
		}
	}
	s.supMu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	httpx.WriteJSON(w, http.StatusOK, out)
}

// grantSupport: POST /api/orgs/{org}/support {operator, hours} -> 201
// {grant, token} (the token shown once).
func (s *server) grantSupport(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Operator string  `json:"operator"`
		Hours    float64 `json:"hours"`
	}
	if !httpx.Decode(w, r, &in) {
		return
	}
	in.Operator = strings.TrimSpace(in.Operator)
	if in.Operator == "" || len(in.Operator) > 128 || strings.ContainsAny(in.Operator, "\r\n\t") {
		httpx.Error(w, http.StatusUnprocessableEntity, "operator: who the grant is for (1..128 characters)")
		return
	}
	d := time.Duration(in.Hours * float64(time.Hour))
	if d < 5*time.Minute || d > maxSupport {
		httpx.Error(w, http.StatusUnprocessableEntity, "hours: from 5 minutes up to 24 hours")
		return
	}
	org := r.PathValue("org")
	dir, ok := s.orgDir(org)
	if !ok {
		httpx.Error(w, http.StatusNotFound, "the org has no contents yet")
		return
	}
	b := make([]byte, 24)
	rand.Read(b)
	tok := "zsup_" + hex.EncodeToString(b)
	now := time.Now().UTC().Truncate(time.Second)
	id := make([]byte, 6)
	rand.Read(id)
	g := supportGrant{ID: "s" + hex.EncodeToString(id), Org: org, Operator: in.Operator, ExpiresAt: now.Add(d), CreatedAt: now,
		CreatedBy: audit.Caller(r).User, SHA384: sha384hex(tok)}
	s.supMu.Lock()
	s.supports[g.SHA384] = g
	err := s.saveSupportLocked(org, dir)
	if err != nil {
		delete(s.supports, g.SHA384)
	}
	s.supMu.Unlock()
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	audit.Note(r, "id", g.ID)
	audit.Note(r, "operator", g.Operator)
	audit.Note(r, "expires_at", g.ExpiresAt) // the token itself is never recorded
	log.Printf("support: org %s granted %s to %q until %s", org, g.ID, g.Operator, g.ExpiresAt.Format(time.RFC3339))
	g.SHA384 = ""
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, http.StatusCreated, map[string]any{"grant": g, "token": tok})
}

// revokeSupport: DELETE /api/orgs/{org}/support/{id} — ends it at once.
func (s *server) revokeSupport(w http.ResponseWriter, r *http.Request) {
	org, id := r.PathValue("org"), r.PathValue("id")
	dir, ok := s.orgDir(org)
	if !ok {
		httpx.Error(w, http.StatusNotFound, "no such grant")
		return
	}
	s.supMu.Lock()
	var found *supportGrant
	for k, g := range s.supports {
		if g.Org == org && g.ID == id {
			found = &g
			delete(s.supports, k)
		}
	}
	err := s.saveSupportLocked(org, dir)
	s.supMu.Unlock()
	if found == nil {
		httpx.Error(w, http.StatusNotFound, "no such grant")
		return
	}
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	audit.Note(r, "operator", found.Operator)
	w.WriteHeader(http.StatusNoContent)
}

// getOrgAudit: GET /api/orgs/{org}/audit?before=&limit= — the org's own
// audit log: what its admins did, enrollments, support grants and the reads
// under them, refused calls that named the org.
func (s *server) getOrgAudit(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	st := s.orgs[r.PathValue("org")]
	s.mu.RUnlock()
	if st == nil {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"records": []audit.Record{}})
		return
	}
	audit.Serve(w, r, st.audit, func(*audit.Record) bool { return true })
}
