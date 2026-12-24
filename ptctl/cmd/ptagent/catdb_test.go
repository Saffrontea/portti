package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/policy"
)

func TestSyncCategories(t *testing.T) {
	files := map[string][]byte{"gambling.trie": []byte("G-trie"), "games.trie": []byte("games-trie"), "adult.trie": []byte("A")}
	m := catdb.Manifest{Version: "0123456789abcdef", Categories: map[string]catdb.CatInfo{}}
	for f, b := range files {
		sum := sha256.Sum256(b)
		m.Categories[strings.TrimSuffix(f, ".trie")] = catdb.CatInfo{File: f, SHA256: hex.EncodeToString(sum[:]), Bytes: uint64(len(b))}
	}
	var fetched []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/categories/db":
			json.NewEncoder(w).Encode(m)
		case strings.HasPrefix(r.URL.Path, "/api/categories/db/"+m.Version+"/"):
			f := filepath.Base(r.URL.Path)
			fetched = append(fetched, f)
			if f == "games.trie" && r.Header.Get("X-Test-Corrupt") != "" {
				w.Write([]byte("bad"))
				return
			}
			w.Write(files[f])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	a := &agent{ctl: srv.URL, token: "t", policyPath: filepath.Join(dir, "policy.json"), client: srv.Client()}
	os.MkdirAll(filepath.Join(dir, "catdb", "fedcba9876543210"), 0o755) // an old version
	p, err := policy.Parse([]byte(`{"default":"allow","rules":[{"name":"g","action":"block","categories":["gambling","games"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.syncCategories(p); err != nil {
		t.Fatal(err)
	}
	var cur catdb.Current
	b, err := os.ReadFile(filepath.Join(dir, "catdb", "current.json"))
	if err != nil || json.Unmarshal(b, &cur) != nil {
		t.Fatal("current.json", err)
	}
	if cur.Version != m.Version || len(cur.Categories) != 2 || cur.Categories["games"].File != "games.trie" {
		t.Fatalf("current %+v", cur)
	}
	if _, err := os.Stat(filepath.Join(dir, "catdb", "fedcba9876543210")); !os.IsNotExist(err) {
		t.Error("old version kept")
	}
	if len(fetched) != 2 {
		t.Error("fetched", fetched)
	}
	// unchanged: nothing fetched again
	fetched = nil
	if err := a.syncCategories(p); err != nil || len(fetched) != 0 {
		t.Error("resync", err, fetched)
	}
	// a corrupted download is refused and not installed
	os.Remove(filepath.Join(dir, "catdb", m.Version, "games.trie"))
	a.cat.done = ""
	a.client = &http.Client{Transport: headerRT{srv.Client().Transport}}
	if err := a.syncCategories(p); err == nil || !strings.Contains(err.Error(), "sha256") {
		t.Error("corrupt trie accepted", err)
	}
	// nothing named: the tries stay for the grace period (ptproxy may still
	// run the policy naming them), then the directory goes
	a.client = srv.Client()
	if err := a.syncCategories(p); err != nil {
		t.Fatal(err)
	}
	p2, _ := policy.Parse([]byte(`{"default":"allow"}`))
	if err := a.syncCategories(p2); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(dir, "catdb", "current.json"))
	if !strings.Contains(string(b), "gambling") || !strings.Contains(string(b), "games") {
		t.Fatal("dropped before the grace period:", string(b))
	}
	for id := range a.cat.dropAt {
		a.cat.dropAt[id] = time.Now().Add(-time.Second)
	}
	if err := a.syncCategories(p2); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "catdb")); !os.IsNotExist(err) {
		t.Error("catdb kept after the grace period")
	}
	// one category dropped of two: kept, then current.json without it
	if err := a.syncCategories(p); err != nil {
		t.Fatal(err)
	}
	p3, _ := policy.Parse([]byte(`{"default":"allow","rules":[{"name":"g","action":"block","categories":["games"]}]}`))
	a.syncCategories(p3)
	if b, _ := os.ReadFile(filepath.Join(dir, "catdb", "current.json")); !strings.Contains(string(b), "gambling") {
		t.Error("gambling dropped at once")
	}
	for id := range a.cat.dropAt {
		a.cat.dropAt[id] = time.Now().Add(-time.Second)
	}
	a.syncCategories(p3)
	if b, _ := os.ReadFile(filepath.Join(dir, "catdb", "current.json")); strings.Contains(string(b), "gambling") || !strings.Contains(string(b), "games") {
		t.Error("after the grace period:", string(b))
	}
	if _, err := os.Stat(filepath.Join(dir, "catdb", m.Version, "gambling.trie")); !os.IsNotExist(err) {
		t.Error("gambling.trie kept")
	}
}

type headerRT struct{ rt http.RoundTripper }

func (h headerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	r.Header.Set("X-Test-Corrupt", "1")
	return h.rt.RoundTrip(r)
}
