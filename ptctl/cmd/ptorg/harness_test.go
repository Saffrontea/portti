package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"portti/ptctl/internal/catview"
	"portti/ptctl/internal/policy"
)

const (
	orgA = "oaaa00000001"
	orgB = "obbb00000002"
)

const testFrame = `{"version":5,"default":"allow","wireguard":{"pool":"10.2.0.0/16","endpoint_host":"10.1.0.1","connector_host":"10.0.0.2"},"orgs":[
	{"id":"` + orgA + `","name":"Acme","login_domain":"acme.example","state":"active","fib":1,
	 "wireguard":{"ifname":"pt1","net":"10.2.1.0/24","port":51830,"dns":"10.2.1.1"}},
	{"id":"` + orgB + `","name":"Beta","state":"active","fib":2,
	 "wireguard":{"ifname":"pt2","net":"10.2.2.0/24","port":51831}}]}`

// fakeCtl is ptctl's agent side as ptorg sees it: the frame and the
// invitations, changeable by the test.
type fakeCtl struct {
	mu      sync.Mutex
	frame   string
	version int
	invites map[string]invite
}

func (f *fakeCtl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer ptctl-orgplane-token" {
		http.Error(w, `{"error":"token"}`, 403)
		return
	}
	switch r.URL.Path {
	case "/api/frame":
		tag := `"` + strings.Repeat("x", f.version) + `"`
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		w.Header().Set("ETag", tag)
		w.Write([]byte(f.frame))
	case "/api/invites":
		json.NewEncoder(w).Encode(map[string]any{"invites": f.invites})
	default:
		http.NotFound(w, r)
	}
}

// setFrame changes the frame (applied at the next sync).
func (f *fakeCtl) setFrame(t *testing.T, change func(*policy.Frame)) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	fr, err := policy.ParseFrame([]byte(f.frame))
	if err != nil {
		t.Fatal(err)
	}
	change(fr)
	fr.Version++
	f.frame, f.version = string(fr.Marshal()), f.version+1
}

// testServer: an org plane with two orgs, both with a tunnel; alice is
// in orgA (group eng), and a user also named alice in orgB.
func testServer(t *testing.T) *server {
	s, _ := testServerCtl(t)
	return s
}

func testServerCtl(t *testing.T) (*server, *fakeCtl) {
	t.Helper()
	fc := &fakeCtl{frame: testFrame, version: 1, invites: map[string]invite{}}
	ts := httptest.NewServer(fc)
	t.Cleanup(ts.Close)
	s := &server{dataDir: t.TempDir(), ctl: newCtl(ts.URL, "ptctl-orgplane-token"), cat: catview.Open(t.TempDir())}
	if err := s.init(); err != nil {
		t.Fatal(err)
	}
	if err := s.syncFrame(); err != nil {
		t.Fatal(err)
	}
	for id, js := range map[string]string{
		orgA: `{"version":1,"groups":[{"id":"g000000000001","name":"eng"}],
			"users":[{"id":"u000000000001","name":"alice","groups":["eng"]}],"default":"allow"}`,
		orgB: `{"version":1,"users":[{"id":"u000000000002","name":"alice","groups":[]}],"default":"allow"}`,
	} {
		c, err := policy.ParseContents([]byte(js))
		if err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		err = s.storeOrg(id, c)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	return s, fc
}

func call(h http.HandlerFunc, method, body string, pathValues map[string]string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	for k, v := range pathValues {
		r.SetPathValue(k, v)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

// issueAgent issues a gateway's agent token, as the host would.
func issueAgent(t *testing.T, s *server) string {
	t.Helper()
	_, tok, err := s.tokens.Create("ptgw", tokenAgent, "host", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
