package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"portti/ptctl/internal/policy"
)

const (
	syncFrame = `{"version":7,"default":"block","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1"},"orgs":[
	{"id":"oaaa00000001","name":"A","state":"active","fib":1,"wireguard":{"ifname":"pt1","net":"10.2.1.0/24","port":51830}},
	{"id":"obbb00000002","name":"B","state":"active","fib":2,"wireguard":{"ifname":"pt2","net":"10.2.2.0/24","port":51831}}]}`
	contentsA = `{"version":3,"users":[{"id":"u000000000001","name":"alice","groups":[]}],"default":"allow"}`
	contentsB = `{"version":1,"users":[{"id":"u000000000002","name":"bob","groups":[]}],"default":"allow"}`
	// B's v2 claims an address of A's tunnel
	contentsB2 = `{"version":2,"users":[{"id":"u000000000002","name":"bob","groups":[]}],"devices":[{"ip":"10.2.1.7","user":"bob"}],"default":"allow"}`
)

type fakePlane struct {
	mu      sync.Mutex
	down    bool
	body    string
	tag     string
	reports []map[string]any
}

func (f *fakePlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		http.Error(w, "down", 503)
		return
	}
	switch r.URL.Path {
	case "/api/agents/report":
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		f.reports = append(f.reports, m)
		w.WriteHeader(204)
	case "/api/categories/db":
		http.Error(w, `{"error":"no category database"}`, 404)
	default:
		if r.Header.Get("If-None-Match") == f.tag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", f.tag)
		w.Write([]byte(f.body))
	}
}

func (f *fakePlane) set(body, tag string) {
	f.mu.Lock()
	f.body, f.tag = body, tag
	f.mu.Unlock()
}

func newSyncAgent(t *testing.T, dir string, ctl, org *httptest.Server) *agent {
	return &agent{ctl: ctl.URL, org: org.URL, token: "t", orgToken: "o", id: "ptgw", client: &http.Client{Timeout: 5 * time.Second},
		policyPath: filepath.Join(dir, "policy.json"), statePath: filepath.Join(dir, "state.json")}
}

func TestSyncMerge(t *testing.T) {
	dir := t.TempDir()
	ptctl, ptorg := &fakePlane{}, &fakePlane{down: true}
	ptctl.set(syncFrame, `"7"`)
	cs, os2 := httptest.NewServer(ptctl), httptest.NewServer(ptorg)
	defer cs.Close()
	defer os2.Close()
	a := newSyncAgent(t, dir, cs, os2)
	read := func() *policy.Policy {
		t.Helper()
		b, err := os.ReadFile(a.policyPath)
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Parse(b)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// ptorg down from the start: nothing is written (the orgs would all be blocked)
	if err := a.syncPolicy(); err == nil || !strings.Contains(err.Error(), "contents") {
		t.Fatalf("ptorg down: %v", err)
	}
	if _, err := os.Stat(a.policyPath); !os.IsNotExist(err) {
		t.Fatal("a policy was written without the orgs' contents")
	}
	// ptorg up: both orgs' contents, generation 1
	ptorg.mu.Lock()
	ptorg.down = false
	ptorg.mu.Unlock()
	ptorg.set(`{"orgs":{"oaaa00000001":`+contentsA+`,"obbb00000002":`+contentsB+`}}`, `"c1"`)
	if err := a.syncPolicy(); err != nil {
		t.Fatal(err)
	}
	p := read()
	if p.Version != 1 || p.OrgByID("oaaa00000001").User("alice") == nil || p.OrgByID("obbb00000002").User("bob") == nil {
		t.Fatalf("merged: v%d %s", p.Version, p.Marshal())
	}
	// unchanged: no new generation
	if err := a.syncPolicy(); err != nil || read().Version != 1 {
		t.Fatalf("unchanged: %v v%d", err, read().Version)
	}
	// B's bad v2: B keeps v1, A is untouched, the rejection is reported
	ptorg.set(`{"orgs":{"oaaa00000001":`+contentsA+`,"obbb00000002":`+contentsB2+`}}`, `"c2"`)
	if err := a.syncPolicy(); err != nil {
		t.Fatal(err)
	}
	if p := read(); len(p.OrgByID("obbb00000002").Devices) != 0 || p.Version != 1 {
		t.Errorf("rejected version applied: v%d", p.Version)
	}
	if err := a.sendReport(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*fakePlane{ptctl, ptorg} {
		rep := f.reports[len(f.reports)-1]
		rej, _ := rep["rejected"].([]any)
		if len(rej) != 1 || rej[0].(map[string]any)["org"] != "obbb00000002" || rep["frame_applied"] != float64(7) {
			t.Errorf("report: %v", rep)
		}
	}
	// a suspended org: a new generation, its traffic blocked
	ptctl.set(strings.Replace(syncFrame, `"name":"A","state":"active"`, `"name":"A","state":"suspended"`, 1), `"8"`)
	if err := a.syncPolicy(); err != nil {
		t.Fatal(err)
	}
	if p := read(); p.Version != 2 || p.OrgByID("oaaa00000001").Default != policy.Block {
		t.Errorf("suspended: v%d %s", p.Version, p.OrgByID("oaaa00000001").Default)
	}
	// a restart with both planes down: what was applied stays, the counter goes on
	ptctl.mu.Lock()
	ptctl.down = true
	ptctl.mu.Unlock()
	ptorg.mu.Lock()
	ptorg.down = true
	ptorg.mu.Unlock()
	b := newSyncAgent(t, dir, cs, os2)
	if err := b.loadState(); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(a.policyPath)
	b.syncPolicy()
	after, _ := os.ReadFile(a.policyPath)
	if string(before) != string(after) || b.gen != 2 || b.good["obbb00000002"].Version != 1 {
		t.Errorf("restart: gen %d, good %v", b.gen, b.good)
	}
	// back up: unchanged contents give no new generation
	ptctl.mu.Lock()
	ptctl.down = false
	ptctl.mu.Unlock()
	ptorg.mu.Lock()
	ptorg.down = false
	ptorg.mu.Unlock()
	if err := b.syncPolicy(); err != nil || read().Version != 2 {
		t.Errorf("after restart: %v v%d", err, read().Version)
	}
}
