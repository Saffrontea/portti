package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/policy"
)

func ut1Feed(t *testing.T, files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func catCall(t *testing.T, h http.HandlerFunc, method, target string, body []byte, pathValues ...string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, bytes.NewReader(body))
	for i := 0; i+1 < len(pathValues); i += 2 {
		r.SetPathValue(pathValues[i], pathValues[i+1])
	}
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

// Feed upload → build → lookup → policy test → what agents fetch; corrections rebuild.
func TestCategoriesAPI(t *testing.T) {
	s := testServer(t)
	if w := catCall(t, s.getCatManifest, "GET", "/api/categories/db", nil); w.Code != 404 {
		t.Fatal("no database yet:", w.Code)
	}
	feed := ut1Feed(t, map[string]string{"blacklists/gambling/domains": "casino.example\nlotto.example\n", "blacklists/games/domains": "play.example\n"})
	w := catCall(t, s.putFeed, "PUT", "/api/categories/feed", feed)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var m catdb.Manifest
	json.Unmarshal(w.Body.Bytes(), &m)

	// the top level naming categories (validated by ptcatdb through policy.Categories)
	s.mu.Lock()
	f := s.frame.Clone()
	f.Rules = []policy.Rule{{Name: "no-gambling", Action: policy.Block, Categories: []string{"gambling"}}}
	f.SiteAliases = [][]string{{"casino.example", "casino.test"}}
	f.Version++
	f, err := policy.ParseFrame(f.Marshal())
	if err == nil {
		err = s.storeFrame(f)
	}
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	w = catCall(t, s.lookupCategories, "GET", "/api/categories/lookup?host=www.casino.test", nil)
	if !strings.Contains(w.Body.String(), `"gambling"`) {
		t.Error("lookup via alias:", w.Body.String())
	}
	f.RequireAuth = false
	s.frame.RequireAuth = false
	w = catCall(t, s.testFrame, "GET", "/api/frame/test?host=casino.example", nil)
	var res map[string]any
	json.Unmarshal(w.Body.Bytes(), &res)
	if res["rule"] != "no-gambling" || res["action"] != "block" {
		t.Error("policy test:", w.Body.String())
	}

	// agents: manifest with ETag, then a trie
	w = catCall(t, s.getCatManifest, "GET", "/api/categories/db", nil)
	if w.Code != 200 || w.Header().Get("ETag") != `"`+m.Version+`"` {
		t.Fatal(w.Code, w.Header())
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("If-None-Match", `"`+m.Version+`"`)
	r.SetPathValue("x", "")
	w2 := httptest.NewRecorder()
	s.getCatManifest(w2, r)
	if w2.Code != 304 {
		t.Error("etag:", w2.Code)
	}
	w = catCall(t, s.getCatFile, "GET", "/x", nil, "version", m.Version, "file", "gambling.trie")
	if w.Code != 200 || !bytes.HasPrefix(w.Body.Bytes(), []byte("ZCAT")) {
		t.Error("trie:", w.Code)
	}
	if w = catCall(t, s.getCatFile, "GET", "/x", nil, "version", m.Version, "file", "../policy.json"); w.Code != 404 {
		t.Error("path outside the version:", w.Code)
	}

	// corrections: invalid rejected (old kept), valid rebuild to a new version
	if w = catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":["nope"]}]`)); w.Code != 422 {
		t.Error("bad correction:", w.Code, w.Body.String())
	}
	w = catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":[]}]`))
	var m2 catdb.Manifest
	json.Unmarshal(w.Body.Bytes(), &m2)
	if w.Code != 200 || m2.Version == m.Version {
		t.Fatal("correction rebuild:", w.Code, w.Body.String())
	}
	w = catCall(t, s.lookupCategories, "GET", "/x?host=casino.example", nil)
	if strings.Contains(w.Body.String(), `"gambling"`) {
		t.Error("corrected host still gambling:", w.Body.String())
	}
	if w = catCall(t, s.getCatFile, "GET", "/x", nil, "version", m.Version, "file", "gambling.trie"); w.Code != 404 {
		t.Error("old version still served:", w.Code)
	}
	// browsing: the entries, a page at a time, and the diff to the previous version
	w = catCall(t, s.listCategory, "GET", "/x?limit=1", nil, "id", "gambling")
	var page struct {
		Version string            `json:"version"`
		Entries []catdb.ListEntry `json:"entries"`
		Next    *string           `json:"next"`
	}
	json.Unmarshal(w.Body.Bytes(), &page)
	if w.Code != 200 || page.Version != m2.Version || len(page.Entries) != 1 || page.Entries[0] != (catdb.ListEntry{Host: "lotto.example", In: true}) || page.Next != nil {
		t.Errorf("entries: %d %s", w.Code, w.Body)
	}
	w = catCall(t, s.listCategory, "GET", "/x", nil, "id", "games")
	if !strings.Contains(w.Body.String(), `"play.example"`) {
		t.Errorf("games entries: %s", w.Body)
	}
	for _, bad := range []string{"uncategorized", "nope"} {
		if w = catCall(t, s.listCategory, "GET", "/x", nil, "id", bad); w.Code != 400 {
			t.Errorf("entries of %s: %d", bad, w.Code)
		}
	}
	w = catCall(t, s.diffCategory, "GET", "/x", nil, "id", "gambling")
	var diff struct {
		From, To string
		Changes  []catdb.Change `json:"changes"`
	}
	json.Unmarshal(w.Body.Bytes(), &diff)
	if w.Code != 200 || diff.From != m.Version || diff.To != m2.Version || len(diff.Changes) != 1 ||
		diff.Changes[0] != (catdb.Change{Host: "casino.example", Was: true, Now: false}) {
		t.Errorf("diff: %d %s", w.Code, w.Body)
	}
	// a restart finds the current version and the previous one
	s2 := &server{dataDir: s.dataDir, agents: map[string]*agentInfo{}}
	if err := s2.init(); err != nil {
		t.Fatal(err)
	}
	if s2.cat.manifest == nil || s2.cat.manifest.Version != m2.Version || len(s2.cat.corr) != 1 || s2.cat.prev != m.Version {
		t.Error("reload:", s2.cat.manifest, s2.cat.corr, s2.cat.prev)
	}
	// one more version (not the first again: versions are named by content): the oldest goes
	w = catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"lotto.example","categories":[]}]`))
	if w.Code != 200 || s.cat.prev != m2.Version {
		t.Fatal("third version:", w.Code, s.cat.prev)
	}
	if _, err := os.Stat(s.cat.path(m.Version)); !os.IsNotExist(err) {
		t.Errorf("oldest version kept: %v", err)
	}
}

// A rejected feed must not replace the source used by later rebuilds.
func TestRejectedFeedPreservesSource(t *testing.T) {
	s := testServer(t)
	feed := ut1Feed(t, map[string]string{"blacklists/gambling/domains": "casino.example\n"})
	if w := catCall(t, s.putFeed, "PUT", "/x", feed); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := catCall(t, s.putFeed, "PUT", "/x", []byte("not gzip")); w.Code != 422 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":[]}]`)); w.Code != 200 {
		t.Fatal("rebuild after rejected upload:", w.Code, w.Body.String())
	}
}

// Failure to persist the current pointer must preserve the running database
// and both source files so a subsequent update can be retried.
func TestCategoriesFailedCommitPreservesInputs(t *testing.T) {
	s := testServer(t)
	feed := ut1Feed(t, map[string]string{"blacklists/gambling/domains": "casino.example\n"})
	if w := catCall(t, s.putFeed, "PUT", "/x", feed); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	current := s.cat.path("current")
	version := s.cat.manifest.Version
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(current, 0700); err != nil {
		t.Fatal(err)
	}
	newFeed := ut1Feed(t, map[string]string{"blacklists/games/domains": "play.example\n"})
	if w := catCall(t, s.putFeed, "PUT", "/x", newFeed); w.Code != 422 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":[]}]`)); w.Code != 422 {
		t.Fatal(w.Code, w.Body.String())
	}
	if s.cat.manifest.Version != version || len(s.cat.corr) != 0 {
		t.Fatal("failed commit changed active database or corrections")
	}
	body, err := os.ReadFile(s.cat.path("feed.tar.gz"))
	if err != nil || !bytes.Equal(body, feed) {
		t.Fatal("failed commit replaced source feed:", err)
	}
	if _, err := os.Stat(s.cat.path("corrections.json")); !os.IsNotExist(err) {
		t.Fatal("failed commit persisted corrections:", err)
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte(version+"\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if w := catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":[]}]`)); w.Code != 200 {
		t.Fatal("retry:", w.Code, w.Body.String())
	}
}

func TestConcurrentCategoryCorrections(t *testing.T) {
	s := testServer(t)
	feed := ut1Feed(t, map[string]string{"blacklists/gambling/domains": "casino.example\n"})
	if w := catCall(t, s.putFeed, "PUT", "/x", feed); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	for i := 0; i < 5; i++ {
		results := make(chan *httptest.ResponseRecorder, 2)
		for _, id := range []string{"games", "news"} {
			go func(id string) {
				results <- catCall(t, s.putCorrections, "PUT", "/x", []byte(`[{"host":"casino.example","categories":["`+id+`"]}]`))
			}(id)
		}
		for j := 0; j < 2; j++ {
			if w := <-results; w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
		}
		body, err := os.ReadFile(s.cat.path("corrections.json"))
		if err != nil {
			t.Fatal(err)
		}
		var persisted []catdb.Correction
		if err := json.Unmarshal(body, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted) != 1 || len(persisted[0].Categories) != 1 {
			t.Fatal("unexpected corrections:", persisted)
		}
		id := persisted[0].Categories[0]
		if s.cat.corr[0].Categories[0] != id {
			t.Fatal("running corrections differ from persisted corrections")
		}
		w := catCall(t, s.lookupCategories, "GET", "/x?host=casino.example", nil)
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"`+id+`"`) {
			t.Fatal("running database differs from persisted corrections:", w.Code, w.Body.String())
		}
	}
}
