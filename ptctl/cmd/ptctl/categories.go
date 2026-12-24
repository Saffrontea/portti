package main

// URL categories: the database ptctl builds (ptcatdb, over cgo) from an
// uploaded UT1 feed plus global corrections, serves to gateways (ptagent
// fetches the tries its policy names) and uses for lookups and policy tests.
//
// Data: <data>/catdb/feed.tar.gz, corrections.json, current (the version in
// use), previous (the one before it, kept for diffs: GET
// /api/categories/{id}/diff), <version>/ (manifest.json + one .trie per
// category). Older versions are removed. ptorg reads the directory (mounted
// read only) for its orgs' lookups: current, previous and the versions are
// world-readable, the feed and the corrections are not.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"portti/ptctl/internal/audit"
	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/catdb/ptcatdb"
	"portti/ptctl/internal/httpx"
	"portti/ptctl/internal/policy"
)

const maxFeed = 512 << 20

var versionRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

type categories struct {
	dir string

	buildMu sync.Mutex // one build at a time

	mu       sync.RWMutex
	db       *ptcatdb.DB
	manifest *catdb.Manifest
	corr     []catdb.Correction
	prev     string // the version before the current one ("" = none kept); under buildMu
}

func (c *categories) path(p ...string) string { return filepath.Join(append([]string{c.dir}, p...)...) }

// load: corrections and the current version (if any).
func (c *categories) load() error {
	// readable by others: ptorg mounts this directory read only (the lists
	// are public data); the feed and corrections stay ptctl's
	if err := os.MkdirAll(c.dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(c.dir, 0o755); err != nil {
		return err
	}
	c.corr = []catdb.Correction{}
	if b, err := os.ReadFile(c.path("corrections.json")); err == nil {
		if err := json.Unmarshal(b, &c.corr); err != nil {
			return fmt.Errorf("catdb corrections: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	v, err := os.ReadFile(c.path("current"))
	if errors.Is(err, os.ErrNotExist) {
		log.Printf("catdb: no database yet (upload a feed: PUT /api/categories/feed)")
		return nil
	}
	if err != nil {
		return err
	}
	if p, err := os.ReadFile(c.path("previous")); err == nil {
		if pv := strings.TrimSpace(string(p)); versionRe.MatchString(pv) {
			if _, err := os.Stat(c.path(pv)); err == nil {
				c.prev = pv
			}
		}
	}
	return c.open(strings.TrimSpace(string(v)))
}

func (c *categories) open(version string) error {
	if !versionRe.MatchString(version) {
		return fmt.Errorf("catdb: bad version %q", version)
	}
	m, err := ptcatdb.ReadManifest(c.path(version))
	if err != nil {
		return err
	}
	db, err := ptcatdb.Open(c.path(version))
	if err != nil {
		return err
	}
	c.publish(db, m, c.corr)
	return nil
}

func (c *categories) publish(db *ptcatdb.DB, m *catdb.Manifest, corr []catdb.Correction) {
	info, _ := db.Info()
	c.mu.Lock()
	old := c.db
	c.db, c.manifest, c.corr = db, m, corr
	c.mu.Unlock()
	old.Close() // no reader holds it: readers take mu.RLock for the call
	log.Printf("catdb: version %s (%d categories) %s", m.Version, len(m.Categories), info)
}

// rebuildLocked validates the proposed inputs before replacing any active
// state. The input update and current pointer are committed under buildMu.
func (c *categories) rebuildLocked(feed string, corr []catdb.Correction, input, staged string) (*catdb.Manifest, error) {
	t0 := time.Now()
	m, err := ptcatdb.Build(feed, c.dir, corr)
	if err != nil {
		return nil, err
	}
	db, err := ptcatdb.Open(c.path(m.Version))
	if err != nil {
		return nil, err
	}
	// Keep the previous source available for rollback without copying a
	// potentially large feed. Both paths are on the same filesystem.
	backup := staged + ".previous"
	hadInput := true
	if err := os.Link(input, backup); errors.Is(err, os.ErrNotExist) {
		hadInput = false
	} else if err != nil {
		db.Close()
		return nil, err
	}
	if err := os.Rename(staged, input); err != nil {
		db.Close()
		os.Remove(backup)
		return nil, err
	}
	if err := httpx.WriteAtomic(c.path("current"), []byte(m.Version+"\n"), 0o644); err != nil {
		db.Close()
		var rollback error
		if hadInput {
			rollback = os.Rename(backup, input)
		} else {
			rollback = os.Remove(input)
		}
		if rollback != nil {
			return nil, errors.Join(err, fmt.Errorf("restore %s from %s: %w", input, backup, rollback))
		}
		return nil, err
	}
	os.Remove(backup)
	c.mu.RLock()
	if c.manifest != nil && c.manifest.Version != m.Version {
		c.prev = c.manifest.Version
	}
	c.mu.RUnlock()
	if c.prev != "" {
		if err := httpx.WriteAtomic(c.path("previous"), []byte(c.prev+"\n"), 0o644); err != nil {
			log.Printf("catdb: previous: %v", err)
			c.prev = ""
		}
	}
	c.publish(db, m, corr)
	// the current and the previous version are kept
	ents, _ := os.ReadDir(c.dir)
	for _, e := range ents {
		if e.IsDir() && e.Name() != m.Version && e.Name() != c.prev && (versionRe.MatchString(e.Name()) || strings.HasPrefix(e.Name(), ".build-")) {
			os.RemoveAll(c.path(e.Name()))
		}
	}
	log.Printf("catdb: built %s in %s (unmapped UT1 lists: %v, invalid lines: %d)", m.Version, time.Since(t0).Round(time.Millisecond), m.Unmapped, m.InvalidLines)
	return m, nil
}

// classify a host under a ruleset (global aliases from p's top level).
func (c *categories) classify(p *policy.Policy, rs *policy.Ruleset, host string) (policy.HostCats, error) {
	var global [][]string
	if rs != &p.Ruleset {
		global = p.SiteAliases
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.db.Classify(host, rs.Spec(global))
}

// ---- handlers ----

// GET /api/categories: the taxonomy, the database in use.
func (s *server) getCategories(w http.ResponseWriter, r *http.Request) {
	s.cat.mu.RLock()
	m := s.cat.manifest
	var info json.RawMessage
	if s.cat.db != nil {
		info, _ = s.cat.db.Info()
	}
	s.cat.mu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"taxonomy": ptcatdb.Taxonomy(), "db": m, "storage": info,
		"attribution": "Domain lists: UT1 blacklists, Université Toulouse Capitole (https://dsi.ut-capitole.fr/blacklists/), CC BY-SA 4.0"})
}

// PUT /api/categories/feed: a UT1 blacklists.tar.gz; rebuilds.
func (s *server) putFeed(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	rc.SetReadDeadline(time.Now().Add(10 * time.Minute))
	rc.SetWriteDeadline(time.Now().Add(15 * time.Minute))
	f, err := os.CreateTemp(s.cat.dir, ".feed-*")
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.Remove(f.Name())
	n, err := io.Copy(f, http.MaxBytesReader(w, r.Body, maxFeed))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, "feed: "+err.Error())
		return
	}
	audit.Note(r, "bytes", n)
	s.cat.buildMu.Lock()
	defer s.cat.buildMu.Unlock()
	s.cat.mu.RLock()
	corr := s.cat.corr
	from := s.cat.version()
	s.cat.mu.RUnlock()
	m, err := s.cat.rebuildLocked(f.Name(), corr, s.cat.path("feed.tar.gz"), f.Name())
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	audit.Note(r, "catdb", audit.Change{From: from, To: m.Version})
	audit.Note(r, "feed_sha256", m.FeedSHA256)
	log.Printf("catdb: feed uploaded by %s (%d bytes)", r.RemoteAddr, n)
	httpx.WriteJSON(w, http.StatusOK, m)
}

// GET/PUT /api/categories/corrections: global fixes (replaced whole); PUT rebuilds.
func (s *server) getCorrections(w http.ResponseWriter, r *http.Request) {
	s.cat.mu.RLock()
	defer s.cat.mu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, s.cat.corr)
}

func (s *server) putCorrections(w http.ResponseWriter, r *http.Request) {
	var corr []catdb.Correction
	if !httpx.DecodeLimit(w, r, &corr, 4<<20) {
		return
	}
	if corr == nil {
		corr = []catdb.Correction{}
	}
	for i := range corr {
		if corr[i].Categories == nil {
			corr[i].Categories = []string{}
		}
	}
	b, _ := json.MarshalIndent(corr, "", "  ")
	s.cat.buildMu.Lock()
	defer s.cat.buildMu.Unlock()
	s.cat.mu.RLock()
	ch := correctionChanges(s.cat.corr, corr)
	audit.Note(r, "corrections_changed", len(ch))
	audit.Note(r, "corrections", capChanges(ch, maxAuditHosts))
	from := s.cat.version()
	s.cat.mu.RUnlock()
	feed := s.cat.path("feed.tar.gz")
	input := s.cat.path("corrections.json")
	if _, err := os.Stat(feed); errors.Is(err, os.ErrNotExist) {
		// Nothing to build yet: keep them for the first build.
		if err := httpx.WriteAtomic(input, b, 0o640); err != nil {
			httpx.Error(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.cat.mu.Lock()
		s.cat.corr = corr
		s.cat.mu.Unlock()
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"corrections": len(corr), "built": false})
		return
	} else if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	f, err := os.CreateTemp(s.cat.dir, ".corrections-*")
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	staged := f.Name()
	defer os.Remove(staged)
	if err := f.Close(); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := httpx.WriteAtomic(staged, b, 0o640); err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	m, err := s.cat.rebuildLocked(feed, corr, input, staged)
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	audit.Note(r, "catdb", audit.Change{From: from, To: m.Version})
	httpx.WriteJSON(w, http.StatusOK, m)
}

// GET /api/categories/lookup?host= (under the top level's ruleset)
func (s *server) lookupCategories(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		httpx.Error(w, http.StatusBadRequest, "host is required")
		return
	}
	s.mu.RLock()
	f := s.frame
	s.mu.RUnlock()
	p, err := f.Policy()
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	rs := &p.Ruleset
	hc, err := s.cat.classify(p, rs, host)
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	s.cat.mu.RLock()
	var v string
	if s.cat.manifest != nil {
		v = s.cat.manifest.Version
	}
	s.cat.mu.RUnlock()
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"host": policy.NormalizeHost(host), "categories": hc.IDs, "missing": hc.Missing, "names": hc.Names, "catdb": v})
}

// browseReq reads ?under=&after=&limit= for category {id}.
func browseReq(r *http.Request) catdb.BrowseReq {
	q := r.URL.Query()
	lim, _ := strconv.Atoi(q.Get("limit"))
	if lim == 0 {
		lim = 100
	}
	return catdb.BrowseReq{Category: r.PathValue("id"), Under: q.Get("under"), After: q.Get("after"), Limit: lim}
}

// GET /api/categories/{id}/entries?under=&after=&limit=: the category's
// explicit entries in the current version, a page at a time (next = the
// after of the next page).
func (s *server) listCategory(w http.ResponseWriter, r *http.Request) {
	s.cat.mu.RLock()
	defer s.cat.mu.RUnlock()
	if s.cat.db == nil {
		httpx.Error(w, http.StatusNotFound, "no category database")
		return
	}
	p, err := s.cat.db.List(browseReq(r))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"version": s.cat.manifest.Version, "entries": p.Entries, "next": p.Next})
}

// GET /api/categories/{id}/diff?under=&after=&limit=: what changed in the
// category from the previous version to the current one.
func (s *server) diffCategory(w http.ResponseWriter, r *http.Request) {
	// buildMu: the previous version's files stay while they are read
	s.cat.buildMu.Lock()
	defer s.cat.buildMu.Unlock()
	if s.cat.prev == "" {
		httpx.Error(w, http.StatusNotFound, "no previous version to compare with")
		return
	}
	old, err := ptcatdb.Open(s.cat.path(s.cat.prev))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer old.Close()
	s.cat.mu.RLock()
	defer s.cat.mu.RUnlock()
	p, err := ptcatdb.Diff(old, s.cat.db, browseReq(r))
	if err != nil {
		httpx.Error(w, http.StatusBadRequest, err.Error())
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"from": s.cat.prev, "to": s.cat.manifest.Version,
		"changes": p.Changes, "next": p.Next, "scanned": p.Scanned})
}

// GET /api/categories/db (agents): the current version's files. 404 = no database.
func (s *server) getCatManifest(w http.ResponseWriter, r *http.Request) {
	s.cat.mu.RLock()
	m := s.cat.manifest
	s.cat.mu.RUnlock()
	if m == nil {
		httpx.Error(w, http.StatusNotFound, "no category database")
		return
	}
	tag := `"` + m.Version + `"`
	w.Header().Set("ETag", tag)
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, m)
}

// GET /api/categories/db/{version}/{file} (agents): one trie of the current version.
func (s *server) getCatFile(w http.ResponseWriter, r *http.Request) {
	ver, file := r.PathValue("version"), r.PathValue("file")
	s.cat.mu.RLock()
	m := s.cat.manifest
	s.cat.mu.RUnlock()
	if m == nil || ver != m.Version {
		httpx.Error(w, http.StatusNotFound, "not the current version")
		return
	}
	var info *catdb.CatInfo
	for _, c := range m.Categories {
		if c.File == file {
			c := c
			info = &c
		}
	}
	if info == nil {
		httpx.Error(w, http.StatusNotFound, "no such file")
		return
	}
	rc := http.NewResponseController(w)
	rc.SetWriteDeadline(time.Now().Add(10 * time.Minute))
	w.Header().Set("ETag", `"`+info.SHA256+`"`)
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, s.cat.path(ver, file))
}

// version: the current database version ("" = none). Caller holds c.mu.
func (c *categories) version() string {
	if c.manifest == nil {
		return ""
	}
	return c.manifest.Version
}

// correctionChanges: per host, its categories before and after (nil = no
// correction), for the hosts whose correction a PUT adds, changes or drops.
func correctionChanges(old, cur []catdb.Correction) map[string]audit.Change {
	was := map[string][]string{}
	for _, c := range old {
		was[c.Host] = c.Categories
	}
	now := map[string][]string{}
	for _, c := range cur {
		now[c.Host] = c.Categories
	}
	out := map[string]audit.Change{}
	for h, v := range now {
		if w, ok := was[h]; !ok || !slices.Equal(w, v) {
			if !ok {
				out[h] = audit.Change{From: nil, To: v}
			} else {
				out[h] = audit.Change{From: w, To: v}
			}
		}
	}
	for h, w := range was {
		if _, ok := now[h]; !ok {
			out[h] = audit.Change{From: w, To: nil}
		}
	}
	return out
}

// maxAuditHosts: how many corrected hosts one audit record names (a PUT may
// replace thousands; the count is recorded too).
const maxAuditHosts = 100

func capChanges(m map[string]audit.Change, n int) map[string]audit.Change {
	if len(m) <= n {
		return m
	}
	hosts := make([]string, 0, len(m))
	for h := range m {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	out := make(map[string]audit.Change, n)
	for _, h := range hosts[:n] {
		out[h] = m[h]
	}
	return out
}
