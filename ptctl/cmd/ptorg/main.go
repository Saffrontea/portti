// ptorg — the org plane's API (docs/org-plane.md).
//
// Owns each org's contents: its directory (users, groups), devices and
// connectors (by enrollment), private apps, admins and ruleset, versioned
// per org with history and an audit log of its own. The frame (which orgs
// exist, what was allocated to them, the top level) is the operator's:
// ptorg reads it from ptctl with a read-only token and validates every change
// of an org against it and against the other orgs.
//
// Callers: the org BFF, with an org admin's console token (ptauth proves
// who; whether that person administers the org is the org's say, checked on
// every request); the gateways (agent token): ptagent fetches the contents
// and reports what it applied, ptproxy relays enrollments and the devices'
// direct configuration. ptorg holds no credential that reaches the operator
// plane: its ptctl token reads the frame and the open invitations, its ptauth
// token (role org) manages org users only.
package main

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/apitoken"
	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/catdb/ptcatdb"
	"portti/ptctl/internal/catview"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
	"portti/ptctl/internal/ptauthc"
	"portti/ptctl/internal/ptq"
)

// ptorg's API tokens (internal/apitoken, <data>/tokens.json): "agent" (a
// gateway: ptagent's contents and reports, ptproxy's relays).
const tokenAgent = "agent"

var tokenRoles = []string{tokenAgent}

var agentIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// orgState is one org's store: <data>/orgs/<id>/{contents.json,
// history/v<N>.json, audit.jsonl}.
type orgState struct {
	dir      string
	contents *policy.Contents // nil: none yet (version 0)
	json     []byte
	audit    *audit.Log
}

func (o *orgState) jsonOrNil() []byte {
	if o == nil {
		return nil
	}
	return o.json
}

func (o *orgState) version() uint64 {
	if o.contents == nil {
		return 0
	}
	return o.contents.Version
}

type server struct {
	dataDir string
	tokens  *apitoken.Store

	ctl     *ctlClient      // ptctl: the frame and the invitations (read only)
	ptauth  *ptauthc.Client // role org; nil: credential endpoints answer 503
	ptquery *ptq.Client     // the log platform; nil: log endpoints answer 503
	cat     *catview.View   // ptctl's category database, read only

	mu        sync.RWMutex // everything below
	frame     *policy.Frame
	frameETag string
	orgs      map[string]*orgState
	pol       *policy.Policy // the frame with every org's contents: what the gateways run
	agents    map[string]*agentInfo
	invites   map[string]invite // org id -> (from ptctl)

	// endpoints of the gateway's WireGuard peers as it observes them
	// (ptagent reports them), for peer-to-peer configuration
	epMu      sync.Mutex
	endpoints policy.Endpoints
	reports   map[string]pathReport // WireGuard key -> what that side last said about its direct peers

	enrollMu sync.Mutex
	enroll   map[string]enrollCode // sha384(code) -> pending enrollment

	supMu    sync.Mutex
	supports map[string]supportGrant // sha384(grant token) -> (support.go)

	audit *audit.Log // ptorg's own (no org: refused calls that name none)
	rec   *audit.Recorder
}

func main() {
	apitoken.Run("/var/db/ptorg", tokenRoles)
	listen := flag.String("listen", "10.3.0.3:8090", "gateway side (agent token: contents, reports, relayed enrollments and direct configuration), on the control-plane tunnel")
	consoleListen := flag.String("console-listen", "127.0.0.1:8091", "console side (the org BFF: org admins' console tokens)")
	dataDir := flag.String("data", "/var/db/ptorg", "data directory")
	ctlURL := flag.String("ctl", "http://10.3.0.2:8080", "ptctl's agent side (the frame, the invitations)")
	ctlTok := flag.String("ctl-token-file", "/usr/local/etc/ptorg/ptctl.token", "ptorg's API token at ptctl (role orgplane) file")
	ptauthURL := flag.String("ptauth-url", "http://10.3.0.2:8443", "ptauth base URL (empty = none)")
	ptauthTok := flag.String("ptauth-token-file", "/usr/local/etc/ptorg/ptauth.token", "ptorg's API token at ptauth (role org) file")
	ptqueryURL := flag.String("ptquery-url", "https://10.0.0.7:6515", "ptquery base URL (log platform; empty = none)")
	ptqueryTok := flag.String("ptquery-token-file", "/usr/local/etc/ptorg/ptquery.token", "ptquery bearer token file")
	ptqueryCA := flag.String("ptquery-ca", "/usr/local/etc/ptorg/root.pem", "the root ptquery's certificate chains to (ptctl's)")
	catDir := flag.String("catdb", "/var/db/ptctl-catdb", "ptctl's category database directory (mounted read only)")
	interval := flag.Duration("interval", 2*time.Second, "frame poll interval")
	flag.Parse()
	httpx.SetProduct("ptorg")

	t, err := httpx.ReadToken(*ctlTok)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{dataDir: *dataDir, ctl: newCtl(*ctlURL, t), cat: catview.Open(*catDir)}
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
		t, err := httpx.ReadToken(*ptqueryTok)
		roots, err2 := ptq.RootFile(*ptqueryCA)
		if err == nil {
			err = err2
		}
		if err != nil {
			log.Printf("logs disabled: %v", err)
		} else {
			s.ptquery = ptq.New(*ptqueryURL, t, roots)
		}
	}
	// the frame first: nothing is served before ptorg knows which orgs exist
	for {
		err := s.syncFrame()
		if err == nil {
			break
		}
		log.Printf("frame: %v (retrying)", err)
		time.Sleep(*interval)
	}
	go s.pollFrame(*interval)

	newServer := func(addr string, h http.Handler) *http.Server {
		return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
			WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	}
	go func() {
		log.Printf("ptorg console API on %s", *consoleListen)
		log.Fatal(newServer(*consoleListen, s.routes(sideConsole)).ListenAndServe())
	}()
	log.Printf("ptorg gateway API on %s (frame v%d, %d orgs, data %s)", *listen, s.frame.Version, len(s.frame.Orgs), s.dataDir)
	log.Fatal(newServer(*listen, s.routes(sideGateway)).ListenAndServe())
}

type side int

const (
	sideBoth side = iota // tests
	sideConsole
	sideGateway
)

func (s *server) routes(sd side) *http.ServeMux {
	mux := http.NewServeMux()
	if sd != sideConsole {
		mux.HandleFunc("GET /api/contents", s.agentAuth(s.getContents))
		mux.HandleFunc("POST /api/agents/report", s.agentAuth(s.postReport))
		mux.HandleFunc("POST /api/agents/endpoints", s.agentAuth(s.postEndpoints))
		mux.HandleFunc("GET /api/device-config", s.agentAuth(s.deviceConfig))
		mux.HandleFunc("POST /api/device-config", s.agentAuth(s.deviceConfig))
		mux.HandleFunc("POST /api/enroll", s.enrollDevice) // the one-time code is the credential
	}
	if sd != sideGateway {
		mux.HandleFunc("POST /api/login", s.rec.Logins(false, s.login)) // the credentials are the credential
		mux.HandleFunc("POST /api/login/refresh", s.rec.Logins(true, s.refreshLogin))
		mux.HandleFunc("POST /api/logout", s.rec.Logins(false, s.logout))
		mux.HandleFunc("POST /api/invite/accept", s.rec.Logins(false, s.acceptInvite)) // the invitation code is
		for _, rt := range []struct {
			pattern string
			h       http.HandlerFunc
			support bool // a support session may call it (reads only)
		}{
			{"GET /api/orgs/{org}", s.getOrg, true},
			{"GET /api/orgs/{org}/policy", s.getOrgPolicy, true},
			{"PUT /api/orgs/{org}/policy", s.putOrgPolicy, false},
			{"GET /api/orgs/{org}/policy/history", s.listOrgHistory, true},
			{"GET /api/orgs/{org}/policy/history/{version}", s.getOrgHistory, true},
			{"GET /api/orgs/{org}/policy/test", s.testOrgPolicy, true},
			{"GET /api/orgs/{org}/categories", s.getCategories, true},
			{"GET /api/orgs/{org}/categories/lookup", s.lookupCategories, true},
			{"GET /api/orgs/{org}/users", s.listUsers, true},
			{"POST /api/orgs/{org}/users", s.createUser, false},
			{"PUT /api/orgs/{org}/users/{name}", s.updateUser, false},
			{"DELETE /api/orgs/{org}/users/{name}", s.deleteUser, false},
			{"POST /api/orgs/{org}/users/{name}/token", s.rotateToken, false},
			{"PUT /api/orgs/{org}/users/{name}/password", s.setPassword, false},
			{"POST /api/orgs/{org}/users/{name}/revoke", s.revokeSessions, false},
			{"POST /api/orgs/{org}/users/{name}/enroll", s.newEnrollment, false},
			{"GET /api/orgs/{org}/groups", s.listGroups, true},
			{"POST /api/orgs/{org}/groups", s.createGroup, false},
			{"PUT /api/orgs/{org}/groups/{name}", s.updateGroup, false},
			{"DELETE /api/orgs/{org}/groups/{name}", s.deleteGroup, false},
			{"GET /api/orgs/{org}/devices", s.listDevices, true},
			{"DELETE /api/orgs/{org}/devices/{ip}", s.deleteDevice, false},
			{"GET /api/orgs/{org}/sites", s.listSites, true},
			{"POST /api/orgs/{org}/sites/{name}/enroll", s.newSiteEnrollment, false},
			{"DELETE /api/orgs/{org}/sites/{name}", s.deleteSite, false},
			{"GET /api/orgs/{org}/connectors", s.listConnectors, true},
			{"POST /api/orgs/{org}/connectors/{name}/enroll", s.newConnectorEnrollment, false},
			{"DELETE /api/orgs/{org}/connectors/{name}", s.deleteConnector, false},
			{"GET /api/orgs/{org}/direct/status", s.directStatus, true},
			{"GET /api/orgs/{org}/logs", s.getOrgLogs, true},
			{"GET /api/orgs/{org}/audit", s.getOrgAudit, true},
			{"GET /api/orgs/{org}/support", s.listSupport, false},
			{"POST /api/orgs/{org}/support", s.grantSupport, false},
			{"DELETE /api/orgs/{org}/support/{id}", s.revokeSupport, false},
		} {
			mux.HandleFunc(rt.pattern, s.orgAuth(rt.h, rt.support))
		}
	}
	return mux
}

func (s *server) init() error {
	s.agents = map[string]*agentInfo{}
	s.orgs = map[string]*orgState{}
	s.invites = map[string]invite{}
	s.supports = map[string]supportGrant{}
	if err := os.MkdirAll(filepath.Join(s.dataDir, "orgs"), 0o750); err != nil {
		return err
	}
	policy.Categories = ptcatdb.Checker{}
	a, err := audit.Open(filepath.Join(s.dataDir, "audit.jsonl"))
	if err != nil {
		return err
	}
	s.audit = a
	s.rec = &audit.Recorder{
		LogFor: func(org string) *audit.Log {
			s.mu.RLock()
			defer s.mu.RUnlock()
			if st := s.orgs[org]; st != nil {
				return st.audit
			}
			return s.audit
		},
		Snapshot: func(r *http.Request) (uint64, []byte) {
			s.mu.RLock()
			defer s.mu.RUnlock()
			if st := s.orgs[r.PathValue("org")]; st != nil {
				return st.version(), st.json
			}
			return 0, nil
		},
	}
	if s.tokens, err = apitoken.Open(filepath.Join(s.dataDir, "tokens.json"), tokenRoles...); err != nil {
		return err
	}
	// the orgs' stores (an org ptctl no longer has is dropped at the first frame)
	ents, err := os.ReadDir(filepath.Join(s.dataDir, "orgs"))
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.IsDir() || !policy.ValidID(e.Name()) {
			continue
		}
		st, err := s.openOrg(e.Name())
		if err != nil {
			return err
		}
		s.orgs[e.Name()] = st
	}
	return nil
}

func (s *server) openOrg(id string) (*orgState, error) {
	dir := filepath.Join(s.dataDir, "orgs", id)
	if err := os.MkdirAll(filepath.Join(dir, "history"), 0o750); err != nil {
		return nil, err
	}
	st := &orgState{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, "contents.json"))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if st.contents, err = policy.ParseContents(b); err != nil {
			return nil, fmt.Errorf("org %s: %w", id, err)
		}
		st.json = b
	}
	if st.audit, err = audit.Open(filepath.Join(dir, "audit.jsonl")); err != nil {
		return nil, err
	}
	s.supMu.Lock()
	err = s.loadSupportLocked(id, dir)
	s.supMu.Unlock()
	if err != nil {
		return nil, err
	}
	return st, nil
}

// contentsMap: every org's contents. Caller holds s.mu.
func (s *server) contentsMap() map[string]*policy.Contents {
	m := map[string]*policy.Contents{}
	for id, st := range s.orgs {
		if st.contents != nil {
			m[id] = st.contents
		}
	}
	return m
}

// rebuild recomputes the merged policy. An org whose stored contents do
// not fit the frame (the operator changed something under it) is merged
// without them, as the gateways would. Caller holds s.mu.
func (s *server) rebuild() error {
	cs := s.contentsMap()
	p, _, rej, err := policy.Merge(s.frame, cs, cs)
	if err != nil {
		return err
	}
	for _, r := range rej {
		log.Printf("org %s: contents v%d do not fit the frame v%d: %s", r.Org, r.Version, s.frame.Version, r.Error)
	}
	s.pol = p
	return nil
}

// clonePolicy: a deep copy of the merged policy. Caller holds s.mu.
func (s *server) clonePolicy() *policy.Policy {
	p, err := policy.Parse(s.pol.Marshal())
	if err != nil {
		panic(err) // a validated policy
	}
	return p
}

// storeOrg writes an org's next contents (history, then current) and
// rebuilds the merged policy. Caller holds s.mu.
func (s *server) storeOrg(id string, c *policy.Contents) error {
	st := s.orgs[id]
	if st == nil {
		var err error
		if st, err = s.openOrg(id); err != nil {
			return err
		}
		s.orgs[id] = st
	}
	b := c.Marshal()
	if err := httpx.WriteAtomic(filepath.Join(st.dir, "history", fmt.Sprintf("v%d.json", c.Version)), b, 0o640); err != nil {
		return err
	}
	if err := httpx.WriteAtomic(filepath.Join(st.dir, "contents.json"), b, 0o640); err != nil {
		return err
	}
	st.contents, st.json = c, b
	return s.rebuild()
}

var errSuspended = errors.New("the org is suspended: its settings cannot be changed")

// changeOrg applies fn to the request's org in a copy of the merged
// policy, validates the result (the org's contents in its frame, with
// every other org's) and stores the org's contents as its next version.
// Only that org's part of the copy is kept.
func (s *server) changeOrg(w http.ResponseWriter, r *http.Request, okStatus int, fn func(p *policy.Policy, o *policy.Org) (any, int, error)) {
	id := r.PathValue("org")
	s.freshFrame()
	s.mu.Lock()
	defer s.mu.Unlock()
	of := s.frame.OrgByID(id)
	if of == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	if of.State != policy.OrgActive {
		httpx.Error(w, http.StatusConflict, errSuspended.Error())
		return
	}
	p := s.clonePolicy()
	o := p.OrgByID(id)
	res, status, err := fn(p, o)
	if err != nil {
		httpx.Error(w, status, err.Error())
		return
	}
	if err := p.Normalize(); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(s.frame, id, err))
		return
	}
	cur := uint64(0)
	if st := s.orgs[id]; st != nil {
		cur = st.version()
	}
	next := p.NormalizedContents(id, cur+1)
	if err := s.frame.Check(id, next, s.contentsMap()); err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, forOrg(s.frame, id, err))
		return
	}
	if err := s.storeOrg(id, next); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	log.Printf("org %s v%d: %s %s by %s", id, next.Version, r.Method, r.URL.Path, describe(audit.Caller(r)))
	httpx.WriteJSON(w, okStatus, map[string]any{"result": res, "version": next.Version})
}

func describe(a audit.Actor) string {
	if a.User != "" {
		return a.Kind + " " + a.User
	}
	return a.Kind
}

// readOrg calls fn with the merged policy and the request's org (read lock held).
func (s *server) readOrg(w http.ResponseWriter, r *http.Request, fn func(p *policy.Policy, o *policy.Org)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o := s.pol.OrgByID(r.PathValue("org"))
	if o == nil {
		httpx.Error(w, http.StatusNotFound, "no such org")
		return
	}
	fn(s.pol, o)
}

// ---- the frame (from ptctl) ----

type ctlClient struct {
	base, token string
	hc          *http.Client
}

func newCtl(base, token string) *ctlClient {
	return &ctlClient{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 10 * time.Second, Transport: httpx.Transport(nil)}}
}

func (c *ctlClient) get(path, etag string) (int, []byte, string, error) {
	req, err := http.NewRequest("GET", c.base+path, nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, resp.Header.Get("ETag"), err
}

func (s *server) pollFrame(every time.Duration) {
	last := ""
	for {
		time.Sleep(every)
		msg := ""
		if err := s.syncFrame(); err != nil {
			msg = err.Error()
		}
		if msg != last {
			if msg == "" {
				log.Printf("frame: recovered")
			} else {
				log.Printf("frame: %s", msg)
			}
			last = msg
		}
	}
}

// freshFrame brings the frame up to date before a change is checked
// against it (a conditional GET, mostly 304): an org's change right after
// the operator's is checked against the operator's new frame, not one up
// to a poll interval old. On failure the frame in hand is used.
func (s *server) freshFrame() {
	if err := s.syncFrame(); err != nil {
		log.Printf("frame: %v (checking against v%d)", err, s.frameVersionNow())
	}
}

func (s *server) frameVersionNow() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.frame.Version
}

// syncFrame fetches the frame (and with a new one, the invitations) and
// applies it: orgs ptctl no longer has are dropped.
func (s *server) syncFrame() error {
	s.mu.RLock()
	etag := s.frameETag
	s.mu.RUnlock()
	st, b, tag, err := s.ctl.get("/api/frame", etag)
	if err != nil {
		return err
	}
	if st == http.StatusNotModified {
		return nil
	}
	if st != http.StatusOK {
		return fmt.Errorf("ptctl: %d %s", st, strings.TrimSpace(string(b)))
	}
	f, err := policy.ParseFrame(b)
	if err != nil {
		return fmt.Errorf("frame from ptctl rejected: %w", err)
	}
	if err := s.syncInvites(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.frame
	s.frame, s.frameETag = f, tag
	if err := s.rebuild(); err != nil {
		s.frame = old // cannot happen: ParseFrame validated it alone
		return err
	}
	for id, st := range s.orgs {
		if f.OrgByID(id) == nil {
			s.dropOrgLocked(id, st)
		}
	}
	if old == nil || old.Version != f.Version {
		log.Printf("frame v%d: %d orgs", f.Version, len(f.Orgs))
	}
	return nil
}

// dropOrgLocked: the operator deleted the org. Its users' credentials go
// from ptauth, its contents and history are removed; its audit log is kept
// (deleted/<id>-<time>.audit.jsonl). Caller holds s.mu.
func (s *server) dropOrgLocked(id string, st *orgState) {
	var users []string
	if st.contents != nil {
		for _, u := range st.contents.Users {
			users = append(users, u.ID)
		}
	}
	go s.forgetUsers(users)
	st.audit.Append(audit.Record{Time: time.Now().UTC(), Actor: audit.Actor{Kind: "host"}, Org: id, Action: "org deleted by the operator",
		Detail: map[string]any{"users": len(users)}})
	st.audit.Close()
	keep := filepath.Join(s.dataDir, "deleted")
	os.MkdirAll(keep, 0o750)
	if err := os.Rename(filepath.Join(st.dir, "audit.jsonl"), filepath.Join(keep, id+"-"+time.Now().UTC().Format("20060102T150405")+".audit.jsonl")); err != nil {
		log.Printf("org %s: keeping its audit log: %v", id, err)
	}
	if err := os.RemoveAll(st.dir); err != nil {
		log.Printf("org %s: %v", id, err)
	}
	delete(s.orgs, id)
	s.supMu.Lock()
	for k, g := range s.supports {
		if g.Org == id {
			delete(s.supports, k)
		}
	}
	s.supMu.Unlock()
	log.Printf("org %s: deleted by the operator (%d users)", id, len(users))
}

// forgetUsers removes users' credentials and sessions from ptauth. The
// directory entry is what grants access; ptauth's leftovers are inert (an
// unknown sub matches no user) but are removed so they cannot linger.
func (s *server) forgetUsers(ids []string) {
	if s.ptauth == nil {
		return
	}
	for _, id := range ids {
		if st, _, err := s.ptauth.Do("DELETE", "/v1/admin/users/"+id, nil); err != nil || (st != 204 && st != 404) {
			log.Printf("ptauth: delete %s: status %d err %v", id, st, err)
		}
	}
}

// ---- invitations (ptctl's; ptorg accepts them) ----

type invite struct {
	SHA384    string    `json:"sha384"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *server) syncInvites() error {
	st, b, _, err := s.ctl.get("/api/invites", "")
	if err != nil {
		return err
	}
	if st != http.StatusOK {
		return fmt.Errorf("ptctl invites: %d", st)
	}
	var in struct {
		Invites map[string]invite `json:"invites"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	s.mu.Lock()
	s.invites = in.Invites
	s.mu.Unlock()
	return nil
}

func sha384hex(s string) string {
	h := sha512.Sum384([]byte(strings.TrimSpace(s)))
	return hex.EncodeToString(h[:])
}

// ---- auth ----

// agentAuth lets a gateway's agent token through.
func (s *server) agentAuth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := httpx.Bearer(r)
		if !ok {
			s.rec.Refuse(w, r, audit.Actor{Kind: "none"}, http.StatusUnauthorized, "missing bearer token")
			return
		}
		tok, err := s.tokens.Verify(t, time.Now())
		if err != nil {
			s.refuseToken(w, r, t, err)
			return
		}
		h(w, audit.WithCaller(r, audit.Actor{Kind: "token", TokenID: tok.ID, Role: tok.Role, Name: tok.Name}))
	}
}

// orgAuth guards the endpoints of one org (path {org}): the console token
// of an admin of that org, or (support: reads only) a support session the
// org granted.
func (s *server) orgAuth(h http.HandlerFunc, support bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, ok := httpx.Bearer(r)
		if !ok {
			s.rec.Refuse(w, r, audit.Actor{Kind: "none"}, http.StatusUnauthorized, "missing bearer token")
			return
		}
		org := r.PathValue("org")
		if who, ok := s.orgAdmin(t, org); ok {
			s.rec.Run(who, w, r, h)
			return
		}
		if who, ok := s.supportSession(t, org); ok {
			if !support || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
				s.rec.Refuse(w, r, who, http.StatusForbidden, "a support session reads only")
				return
			}
			s.rec.Run(who, w, r, h)
			s.recordSupportRead(who, r)
			return
		}
		s.refuseToken(w, r, t, nil)
	}
}

// refuseToken refuses a bearer token that does not work here: the record
// names it as far as it can be told (never the token).
func (s *server) refuseToken(w http.ResponseWriter, r *http.Request, secret string, err error) {
	who := s.whoIs(secret)
	why := "token not allowed here"
	if err != nil && !errors.Is(err, apitoken.ErrFormat) {
		why = err.Error()
	}
	httpx.Error(w, http.StatusForbidden, "token not allowed here")
	s.rec.RecordRefused(r, who, http.StatusForbidden, why, nil)
}

// ---- the gateways ----

type agentInfo struct {
	ID       string    `json:"id"`
	LastSeen time.Time `json:"last_seen"`
	Report   *report   `json:"report,omitempty"`
}

// report is what an agent applied (as it reports it to ptctl, with the
// reasons of its rejections).
type report struct {
	At            time.Time          `json:"at"`
	FrameApplied  uint64             `json:"frame_applied"`
	Generation    uint64             `json:"generation"`
	Orgs          map[string]uint64  `json:"orgs"`
	Rejected      []policy.Rejection `json:"rejected,omitempty"`
	WgKeys        map[string]string  `json:"wg_public_keys,omitempty"`
	FwGeneration  uint64             `json:"fw_generation"`
	FwError       string             `json:"fw_error,omitempty"`
	FrameError    string             `json:"frame_error,omitempty"`
	ContentsError string             `json:"contents_error,omitempty"`
	CatdbVersion  string             `json:"catdb,omitempty"`
	Fibs          int                `json:"fibs,omitempty"`
}

func (s *server) touchAgent(r *http.Request, f func(a *agentInfo)) {
	id := r.Header.Get("X-Portti-Agent")
	if !agentIDRe.MatchString(id) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.agents[id]
	if a == nil {
		a = &agentInfo{ID: id}
		s.agents[id] = a
	}
	a.LastSeen = time.Now()
	if f != nil {
		f(a)
	}
}

// contentsTag: an ETag over the orgs' versions. Caller holds s.mu.
func (s *server) contentsTag() string {
	ids := make([]string, 0, len(s.orgs))
	for id := range s.orgs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for _, id := range ids {
		fmt.Fprintf(&b, "%s:%d,", id, s.orgs[id].version())
	}
	return `"` + sha384hex(b.String())[:24] + `"`
}

// getContents: GET /api/contents (agents) -> {"orgs": {id: contents}} of
// every org of the frame that has contents.
func (s *server) getContents(w http.ResponseWriter, r *http.Request) {
	s.touchAgent(r, nil)
	s.mu.RLock()
	tag := s.contentsTag()
	if r.Header.Get("If-None-Match") == tag {
		s.mu.RUnlock()
		w.WriteHeader(http.StatusNotModified)
		return
	}
	out := map[string]json.RawMessage{}
	for id, st := range s.orgs {
		if st.contents != nil && s.frame.OrgByID(id) != nil {
			out[id] = st.json
		}
	}
	s.mu.RUnlock()
	w.Header().Set("ETag", tag)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"orgs": out})
}

func (s *server) postReport(w http.ResponseWriter, r *http.Request) {
	var rep report
	if !httpx.DecodeLimit(w, r, &rep, 1<<20) {
		return
	}
	rep.At = time.Now()
	for org, k := range rep.WgKeys {
		if !policy.ValidID(org) || len(k) != 44 {
			delete(rep.WgKeys, org)
		}
	}
	s.touchAgent(r, func(a *agentInfo) { a.Report = &rep })
	w.WriteHeader(http.StatusNoContent)
}

// applied: per gateway, the org's version in force and its newest refused
// one with the reason, with other orgs' ids hidden. Caller holds s.mu.
func (s *server) applied(org string) map[string]any {
	out := map[string]any{}
	for id, a := range s.agents {
		if a.Report == nil {
			continue
		}
		v := map[string]any{"version": a.Report.Orgs[org], "at": a.Report.At}
		for _, rj := range a.Report.Rejected {
			if rj.Org == org {
				v["rejected"] = map[string]any{"version": rj.Version, "error": s.hideOtherOrgs(org, rj.Error)}
			}
		}
		out[id] = v
	}
	return out
}

// hideOtherOrgs: a validation message as org's admins may read it. Caller
// holds s.mu.
func (s *server) hideOtherOrgs(org, msg string) string { return orgMessage(s.frame, org, msg) }

// forOrg is orgMessage of a validation error.
func forOrg(f *policy.Frame, org string, err error) string { return orgMessage(f, org, err.Error()) }

// orgMessage: what org's admins may read of a validation message. One that
// names another org (a conflict across orgs: an address, a network, a key,
// or that org's own trouble) would tell them that org's id, names and
// addresses: it says only that there is a conflict.
func orgMessage(f *policy.Frame, org, msg string) string {
	for _, of := range f.Orgs {
		if of.ID != org && strings.Contains(msg, of.ID) {
			return "policy: this conflicts with another org (an address, network or key it already has)"
		}
	}
	return msg
}

// gatewayKey is the WireGuard public key of the org's tunnel, as the gateway
// agents report it. Caller holds s.mu.
func (s *server) gatewayKey(org string) string {
	ids := make([]string, 0, len(s.agents))
	for id, a := range s.agents {
		if a.Report != nil && a.Report.WgKeys[org] != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	return s.agents[ids[0]].Report.WgKeys[org]
}

// ---- small helpers ----

func versionParam(r *http.Request) (uint64, bool) {
	v, err := strconv.ParseUint(r.PathValue("version"), 10, 64)
	return v, err == nil
}
