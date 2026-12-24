// ptctl — the operator plane (docs/org-plane.md).
//
// Owns the frame of the policy (the org registry with what the platform
// allocated to each org, and the top level: traffic of no org, shared
// infrastructure), versioned with history; the URL category database; the
// gateway CA; API tokens. Serves the operator's API + UI, and the frame to
// the gateways' agents and to the org plane (ptorg), read only. An org's
// contents (directory, devices, rules) are the org's and live in ptorg:
// ptctl never holds them and accepts no org admin's credential.
package main

import (
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/catdb/ptcatdb"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptauthc"
	"portti/ptctl/internal/ptest"
	"portti/ptctl/internal/ptq"
)

//go:embed ui.html
var uiHTML []byte

// A new control plane starts with no org and lets everything of no org
// through except example.com (create orgs with POST /api/orgs).
const seedFrame = `{"version":1,"default":"block","rules":[
 {"name":"block-example","action":"block","hosts":["example.com","*.example.com"]}],"orgs":[]}`

var agentIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// ptctl's API tokens (internal/apitoken, <data>/tokens.json): "admin" (an
// operator: the operator API), "agent" (a gateway: the frame, the CA, the
// category database), "orgplane" (ptorg: the frame and the invitations).
const (
	tokenAdmin    = "admin"
	tokenAgent    = "agent"
	tokenOrgPlane = "orgplane"
)

var tokenRoles = []string{tokenAdmin, tokenAgent, tokenOrgPlane}

type server struct {
	dataDir string
	tokens  *apitoken.Store

	mu        sync.RWMutex // frame + agents + invites
	frame     *policy.Frame
	frameJSON []byte
	agents    map[string]*agentInfo
	invites   map[string]invite // org id ->

	ca *authority

	ptauth  *ptauthc.Client // ptauth's token API; nil: those endpoints answer 503
	ptquery *ptq.Client     // the log platform; nil: log endpoints answer 503

	cat *categories // URL category database (categories.go)

	audit *audit.Log
	rec   *audit.Recorder

	ops           *operators // people (operators.go)
	secureCookies bool       // the session cookie only over TLS
}

func main() {
	apitoken.Run("/var/db/ptctl", tokenRoles)
	listen := flag.String("listen", "10.0.0.3:8080", "listen address (operator API + UI; everything if -agent-listen is empty)")
	agentListen := flag.String("agent-listen", "", "separate listen address for gateways and the org plane, e.g. on the control-plane tunnel")
	dataDir := flag.String("data", "/var/db/ptctl", "data directory")
	ptauthURL := flag.String("ptauth-url", "http://10.0.0.3:8443", "ptauth base URL (its token API; empty = none)")
	ptauthTok := flag.String("ptauth-token-file", "/usr/local/etc/ptctl/ptauth.token", "ptctl's API token at ptauth (role admin) file")
	ptqueryURL := flag.String("ptquery-url", "https://10.0.0.7:6515", "ptquery base URL (log platform; empty = none). Its certificate must chain to ptctl's root CA")
	ptqueryTok := flag.String("ptquery-token-file", "/usr/local/etc/ptctl/ptquery.token", "ptquery bearer token file")
	secure := flag.Bool("secure-cookies", false, "mark the operators' session cookie Secure (behind TLS)")
	flag.Parse()
	httpx.SetProduct("ptctl")

	s := &server{dataDir: *dataDir, agents: map[string]*agentInfo{}, secureCookies: *secure}
	if err := s.init(); err != nil {
		log.Fatal(err)
	}
	go s.tokens.FlushEvery(time.Minute, nil, log.Printf)
	if *ptauthURL != "" {
		if t, err := httpx.ReadToken(*ptauthTok); err != nil {
			log.Printf("ptauth disabled: %v", err)
		} else {
			s.ptauth = ptauthc.New(*ptauthURL, t)
		}
	}
	if *ptqueryURL != "" {
		if t, err := httpx.ReadToken(*ptqueryTok); err != nil {
			log.Printf("logs disabled (no ptquery token): %v", err)
		} else {
			s.ptquery = ptq.New(*ptqueryURL, t, ptq.RootPool(s.ca.cert))
		}
	}

	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{
			Addr:              addr,
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
	}
	if *agentListen == "" {
		log.Printf("ptctl listening on %s (all APIs; frame v%d, data %s)", *listen, s.frame.Version, s.dataDir)
		log.Fatal(newServer(*listen, s.routes(sideBoth)).ListenAndServe())
	}
	go func() {
		log.Printf("ptctl agent API on %s", *agentListen)
		log.Fatal(newServer(*agentListen, s.routes(sideAgent)).ListenAndServe())
	}()
	log.Printf("ptctl operator API + UI on %s (frame v%d, data %s)", *listen, s.frame.Version, s.dataDir)
	log.Fatal(newServer(*listen, s.routes(sideAdmin)).ListenAndServe())
}

// Which listener a mux is for. With -agent-listen, gateways and the org
// plane use the agent side -- reachable only through the control-plane
// tunnel -- and operators use the admin side.
type side int

const (
	sideBoth side = iota
	sideAdmin
	sideAgent
)

func (s *server) routes(sd side) *http.ServeMux {
	mux := http.NewServeMux()
	admin := sd != sideAgent
	agent := sd != sideAdmin
	mux.HandleFunc("GET /api/ca/root.pem", s.getRootCA) // public on purpose
	if agent {
		frameRoles := []string{tokenAgent, tokenOrgPlane}
		if admin {
			frameRoles = append(frameRoles, tokenAdmin)
		}
		mux.HandleFunc("GET /api/frame", s.auth(s.getFrame, frameRoles...))
		mux.HandleFunc("POST /api/agents/report", s.auth(s.postReport, tokenAgent))
		mux.HandleFunc("POST /api/ca/intermediate", s.auth(s.postIntermediate, tokenAgent))
		mux.HandleFunc("GET /api/categories/db", s.auth(s.getCatManifest, tokenAgent))
		mux.HandleFunc("GET /api/categories/db/{version}/{file}", s.auth(s.getCatFile, tokenAgent))
		mux.HandleFunc("GET /api/invites", s.auth(s.listInvites, tokenOrgPlane))
	}
	if admin {
		if !agent {
			mux.HandleFunc("GET /api/frame", s.auth(s.getFrame, tokenAdmin))
		}
		mux.HandleFunc("POST /api/login", s.rec.Logins(false, s.login)) // the credentials are the credential
		mux.HandleFunc("POST /api/logout", s.rec.Logins(false, s.logout))
		mux.HandleFunc("POST /api/operators/accept", s.rec.Logins(false, s.acceptOperator)) // the invitation code is
		mux.HandleFunc("GET /api/session", s.whoami)
		mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'")
			w.Write(uiHTML)
		})
		for _, rt := range []struct {
			pattern string
			h       http.HandlerFunc
		}{
			{"PUT /api/frame/top", s.putTop},
			{"GET /api/frame/history", s.listHistory},
			{"GET /api/frame/history/{version}", s.getHistory},
			{"GET /api/frame/test", s.testFrame},
			{"GET /api/orgs", s.listOrgs},
			{"POST /api/orgs", s.createOrg},
			{"GET /api/orgs/{org}", s.getOrg},
			{"PUT /api/orgs/{org}", s.updateOrg},
			{"DELETE /api/orgs/{org}", s.deleteOrg},
			{"POST /api/orgs/{org}/invite", s.inviteOrg},
			{"GET /api/categories", s.getCategories},
			{"GET /api/categories/lookup", s.lookupCategories},
			{"GET /api/categories/{id}/entries", s.listCategory},
			{"GET /api/categories/{id}/diff", s.diffCategory},
			{"PUT /api/categories/feed", s.putFeed},
			{"GET /api/categories/corrections", s.getCorrections},
			{"PUT /api/categories/corrections", s.putCorrections},
			{"GET /api/ca/issued", s.listIssued},
			{"GET /api/logs", s.getLogs},
			{"GET /api/stats", s.getStats},
			{"POST /api/query", s.postQuery},
			{"GET /api/agents", s.getAgents},
			{"GET /api/audit", s.getAudit},
			{"GET /api/tokens", s.listTokens},
			{"POST /api/tokens", s.createToken},
			{"DELETE /api/tokens/{id}", s.deleteToken},
			{"GET /api/ptauth/tokens", s.listPtauthTokens},
			{"POST /api/ptauth/tokens", s.createPtauthToken},
			{"DELETE /api/ptauth/tokens/{id}", s.deletePtauthToken},
			{"GET /api/ptauth/throttles", s.listPtauthThrottles},
			{"POST /api/ptauth/throttles/clear", s.clearPtauthThrottles},
			{"GET /api/operators", s.listOperators},
			{"POST /api/operators/invite", s.inviteOperator},
			{"DELETE /api/operators/{id}", s.deleteOperator},
			{"DELETE /api/operators/invites/{name}", s.withdrawInvite},
		} {
			mux.HandleFunc(rt.pattern, s.auth(rt.h, tokenAdmin))
		}
	}
	return mux
}

func (s *server) init() error {
	if err := os.MkdirAll(filepath.Join(s.dataDir, "history"), 0o750); err != nil {
		return err
	}
	// frames' category parts are checked by ptcatdb (before any frame is read)
	policy.Categories = ptcatdb.Checker{}
	a, err := audit.Open(filepath.Join(s.dataDir, "audit.jsonl"))
	if err != nil {
		return err
	}
	s.audit = a
	s.rec = &audit.Recorder{Log: a, Snapshot: func(*http.Request) (uint64, []byte) { return s.frameSnapshot() }}
	if s.tokens, err = apitoken.Open(filepath.Join(s.dataDir, "tokens.json"), tokenRoles...); err != nil {
		return err
	}
	s.tokens.OnExternal = s.hostTokenChanges
	if s.ops, err = openOperators(operatorsPath(s.dataDir)); err != nil {
		return err
	}
	s.cat = &categories{dir: filepath.Join(s.dataDir, "catdb")}
	if err := s.cat.load(); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(s.dataDir, "policy.json")); err == nil {
		return fmt.Errorf("%s/policy.json: a whole policy (orgs inside) is no longer read; split it into the frame and the orgs' contents (docs/org-plane.md)", s.dataDir)
	}
	cur := filepath.Join(s.dataDir, "frame.json")
	b, err := os.ReadFile(cur)
	if errors.Is(err, os.ErrNotExist) {
		b = []byte(seedFrame)
	} else if err != nil {
		return err
	}
	f, err := policy.ParseFrame(b)
	if err != nil {
		return fmt.Errorf("%s: %w", cur, err)
	}
	if err := s.storeFrame(f); err != nil {
		return err
	}
	if err := s.loadInvites(); err != nil {
		return err
	}
	if s.ca, err = loadOrCreateCA(filepath.Join(s.dataDir, "ca")); err != nil {
		return err
	}
	return nil
}

// storeFrame writes history + current atomically and swaps it in. Caller
// holds s.mu (or is init).
func (s *server) storeFrame(f *policy.Frame) error {
	b := f.Marshal()
	hist := filepath.Join(s.dataDir, "history", fmt.Sprintf("v%d.json", f.Version))
	if err := httpx.WriteAtomic(hist, b, 0o640); err != nil {
		return err
	}
	if err := httpx.WriteAtomic(filepath.Join(s.dataDir, "frame.json"), b, 0o640); err != nil {
		return err
	}
	s.frame, s.frameJSON = f, b
	return nil
}

// frameSnapshot: the version and its stored JSON (immutable once stored).
func (s *server) frameSnapshot() (uint64, []byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.frame.Version, s.frameJSON
}

// changeFrame applies fn to a copy of the frame, validates it and stores it
// as the next version. fn answers nothing; on error status is the answer.
func (s *server) changeFrame(w http.ResponseWriter, r *http.Request, okStatus int, fn func(f *policy.Frame) (any, int, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.frame.Clone()
	res, status, err := fn(f)
	if err != nil {
		httpx.Error(w, status, err.Error())
		return
	}
	f.Version = s.frame.Version + 1
	next, err := policy.ParseFrame(f.Marshal())
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if err := s.storeFrame(next); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("frame v%d: %s %s by %s", next.Version, r.Method, r.URL.Path, describe(audit.Caller(r)))
	httpx.WriteJSON(w, okStatus, map[string]any{"result": res, "frame_version": next.Version})
}

func describe(a audit.Actor) string {
	switch {
	case a.Kind == "operator":
		return "operator " + a.Name + " (" + a.User + ")"
	case a.TokenID != "":
		return "token " + a.TokenID
	}
	return a.Kind
}

// ---- auth ----

// auth lets through the API tokens of these roles, and (where operators
// may call: role admin) an operator's console session.
func (s *server) auth(h http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := httpx.Bearer(r)
		if !ok {
			if _, ss := s.sessionOf(r); ss != nil && slices.Contains(roles, tokenAdmin) {
				// a cookie comes with every request to this site: a change
				// also needs a header no other site's page can send
				if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get("X-Portti-CSRF") == "" {
					s.rec.Refuse(w, r, operatorActor(ss.op), http.StatusForbidden, "missing X-Portti-CSRF")
					return
				}
				s.rec.Run(operatorActor(ss.op), w, r, h)
				return
			}
			s.rec.Refuse(w, r, audit.Actor{Kind: "none"}, http.StatusUnauthorized, "missing bearer token or session")
			return
		}
		tok, err := s.tokens.Verify(t, time.Now())
		switch {
		case err != nil:
			s.refuseToken(w, r, t, tok, err)
		case !slices.Contains(roles, tok.Role):
			s.rec.Refuse(w, r, tokenActor(tok), http.StatusForbidden, "token not allowed here")
		case tok.Role == tokenAdmin:
			s.rec.Run(tokenActor(tok), w, r, h)
		default: // machines: their reads and reports are not audited
			h(w, audit.WithCaller(r, tokenActor(tok)))
		}
	}
}

// ---- the frame ----

// getFrame: agents poll it (ETag), ptorg too, the UI reads it.
func (s *server) getFrame(w http.ResponseWriter, r *http.Request) {
	s.touchAgent(r, nil)
	s.mu.RLock()
	b, v := s.frameJSON, s.frame.Version
	s.mu.RUnlock()
	w.Header().Set("ETag", httpx.ETag(v))
	if r.Header.Get("If-None-Match") == httpx.ETag(v) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

// putTop replaces the top level (everything but the orgs, which have their
// own endpoints): {require_auth, identity, wireguard, ruleset...}.
func (s *server) putTop(w http.ResponseWriter, r *http.Request) {
	var top policy.Frame
	top.RequireAuth = true // kept when the body omits it (ParseFrame does the same)
	if !httpx.DecodeLimit(w, r, &top, 1<<20) {
		return
	}
	if top.Orgs != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, "orgs are managed via /api/orgs; remove the \"orgs\" key")
		return
	}
	if im := r.Header.Get("If-Match"); im != "" && im != httpx.ETag(s.frameVersion()) {
		httpx.Error(w, http.StatusPreconditionFailed, fmt.Sprintf("frame changed meanwhile (now v%d); reload and retry", s.frameVersion()))
		return
	}
	s.changeFrame(w, r, http.StatusOK, func(f *policy.Frame) (any, int, error) {
		top.Orgs = f.Orgs
		*f = top
		return nil, 0, nil
	})
}

func (s *server) frameVersion() uint64 {
	v, _ := s.frameSnapshot()
	return v
}

func (s *server) listHistory(w http.ResponseWriter, r *http.Request) {
	ents, err := os.ReadDir(filepath.Join(s.dataDir, "history"))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	type item struct {
		Version uint64    `json:"version"`
		Stored  time.Time `json:"stored"`
	}
	out := []item{}
	for _, e := range ents {
		name, ok := strings.CutSuffix(strings.TrimPrefix(e.Name(), "v"), ".json")
		v, err := strconv.ParseUint(name, 10, 64)
		if !ok || err != nil {
			continue
		}
		it := item{Version: v}
		if fi, err := e.Info(); err == nil {
			it.Stored = fi.ModTime()
		}
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version > out[j].Version })
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (s *server) getHistory(w http.ResponseWriter, r *http.Request) {
	v, err := strconv.ParseUint(r.PathValue("version"), 10, 64)
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "bad version")
		return
	}
	b, err := os.ReadFile(filepath.Join(s.dataDir, "history", fmt.Sprintf("v%d.json", v)))
	if err != nil {
		httpx.Error(w, http.StatusNotFound, "no such version")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(b)
}

// testFrame: GET /api/frame/test — what the top level decides for traffic
// of no org.
func (s *server) testFrame(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	f := s.frame
	s.mu.RUnlock()
	p, err := f.Policy()
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	ptest.Write(w, r, p, nil, nil, s.cat.classify)
}
