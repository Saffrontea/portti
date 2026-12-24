package main

// URL category tries for ptproxy: only the categories the policy names, of
// the version ptctl has now, under <policy dir>/catdb/<version>/, with
// catdb/current.json saying what is there (ptproxy watches it).
//
// Order matters both ways, or ptproxy runs a policy whose categories it
// lacks (block rules naming them then match every host: fail-closed):
// tries a policy adds are synced before the policy is written; tries it no
// longer names stay for catGrace after that (ptproxy picks the new policy up
// within a few seconds), and only then leave current.json and the disk.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/policy"
)

const maxTrie = 1 << 30

// catGrace: how long a category no longer named stays (ptproxy reloads its
// policy every 2 s; ptagent writes the policy right after this sync).
var catGrace = 15 * time.Second

var (
	catVersionRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	catFileRe    = regexp.MustCompile(`^[a-z0-9_]{1,32}\.trie$`)
)

type catState struct {
	etag     string
	manifest *catdb.Manifest
	none     bool   // ptctl said it has no database (logged once)
	done     string // version + ids of the last complete sync (no rehashing every poll)
	// held categories no longer named, and until when they stay
	dropAt map[string]time.Time
}

func (a *agent) catDir() string { return filepath.Join(filepath.Dir(a.policyPath), "catdb") }

// syncCategories makes catdb/ hold what p names. An error = try again
// (the policy is not written meanwhile); ptctl having no database is no
// error (ptproxy then fails closed on those rules and says so).
func (a *agent) syncCategories(p *policy.Policy) error {
	dir := a.catDir()
	ids := a.keepIDs(p.CategoryIDs(), dir, time.Now())
	if len(ids) == 0 {
		if _, err := os.Stat(dir); err == nil {
			log.Printf("catdb: no categories named: removing %s", dir)
			return os.RemoveAll(dir)
		}
		return nil
	}
	m, err := a.catManifest()
	if err != nil {
		return err
	}
	if m == nil {
		if !a.cat.none {
			log.Printf("catdb: ptctl has no category database; ptproxy blocks on rules naming %v", ids)
			a.cat.none = true
		}
		return os.RemoveAll(dir)
	}
	a.cat.none = false
	key := m.Version + " " + fmt.Sprint(ids)
	if key == a.cat.done {
		if _, err := os.Stat(filepath.Join(dir, "current.json")); err == nil {
			return nil
		}
	}
	if !catVersionRe.MatchString(m.Version) {
		return fmt.Errorf("catdb: bad version %q", m.Version)
	}
	vdir := filepath.Join(dir, m.Version)
	if err := os.MkdirAll(vdir, 0o755); err != nil {
		return err
	}
	cur := catdb.Current{Version: m.Version, Categories: map[string]catdb.CurFile{}}
	for _, id := range ids {
		c, ok := m.Categories[id]
		if !ok {
			continue // not a predefined category of this version: ptproxy treats it as missing
		}
		if !catFileRe.MatchString(c.File) {
			return fmt.Errorf("catdb: bad file name %q", c.File)
		}
		path := filepath.Join(vdir, c.File)
		if fileSHA(path) != c.SHA256 {
			if err := a.fetchTrie(m.Version, c, path); err != nil {
				return err
			}
			log.Printf("catdb: %s %s (%d bytes)", m.Version, c.File, c.Bytes)
		}
		cur.Categories[id] = catdb.CurFile{File: c.File, SHA256: c.SHA256, Bytes: c.Bytes}
	}
	b, _ := json.MarshalIndent(cur, "", "  ")
	cp := filepath.Join(dir, "current.json")
	if old, err := os.ReadFile(cp); err != nil || !bytes.Equal(old, b) {
		if err := writeAtomic(cp, b, 0o644); err != nil {
			return err
		}
		names := make([]string, 0, len(cur.Categories))
		for id := range cur.Categories {
			names = append(names, id)
		}
		sort.Strings(names)
		log.Printf("catdb: holding %s: %v", m.Version, names)
	}
	// what is no longer named, and older versions, go (ptproxy keeps a
	// version it mapped until it loads the next: unlinking is safe)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.IsDir() && e.Name() != m.Version {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	files, _ := os.ReadDir(vdir)
	keep := map[string]bool{}
	for _, c := range cur.Categories {
		keep[c.File] = true
	}
	for _, f := range files {
		if !keep[f.Name()] {
			os.Remove(filepath.Join(vdir, f.Name()))
		}
	}
	a.cat.done = key
	return nil
}

// keepIDs: the categories to hold — those named, and those held now that
// are no longer named, until their grace period ends.
func (a *agent) keepIDs(named []string, dir string, now time.Time) []string {
	want := map[string]bool{}
	for _, id := range named {
		want[id] = true
	}
	if a.cat.dropAt == nil {
		a.cat.dropAt = map[string]time.Time{}
	}
	var cur catdb.Current
	if b, err := os.ReadFile(filepath.Join(dir, "current.json")); err == nil && json.Unmarshal(b, &cur) == nil {
		for id := range cur.Categories {
			if _, ok := a.cat.dropAt[id]; !ok && !want[id] {
				a.cat.dropAt[id] = now.Add(catGrace)
				log.Printf("catdb: %s no longer named: kept until %s (ptproxy may still run the policy naming it)", id, now.Add(catGrace).Format(time.TimeOnly))
			}
		}
	}
	for id, t := range a.cat.dropAt {
		switch {
		case want[id], now.After(t):
			delete(a.cat.dropAt, id)
		default:
			want[id] = true
		}
	}
	ids := make([]string, 0, len(want))
	for id := range want {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// catManifest: ptctl's current version (cached by ETag); nil = none.
func (a *agent) catManifest() (*catdb.Manifest, error) {
	req, err := a.request("GET", "/api/categories/db", nil)
	if err != nil {
		return nil, err
	}
	if a.cat.etag != "" {
		req.Header.Set("If-None-Match", a.cat.etag)
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("catdb: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return a.cat.manifest, nil
	case http.StatusNotFound:
		a.cat = catState{none: a.cat.none}
		return nil, nil
	case http.StatusOK:
	default:
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("catdb: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	var m catdb.Manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&m); err != nil {
		return nil, fmt.Errorf("catdb manifest: %w", err)
	}
	a.cat.etag, a.cat.manifest = resp.Header.Get("ETag"), &m
	return &m, nil
}

func (a *agent) fetchTrie(version string, c catdb.CatInfo, path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	req, err := a.request("GET", "/api/categories/db/"+version+"/"+c.File, nil)
	if err != nil {
		return err
	}
	req = req.WithContext(ctx)
	resp, err := (&http.Client{Transport: a.client.Transport}).Do(req) // no overall timeout: tries can be large
	if err != nil {
		return fmt.Errorf("catdb %s: %w", c.File, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("catdb %s: %s", c.File, resp.Status)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxTrie))
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("catdb %s: %w", c.File, err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != c.SHA256 {
		return fmt.Errorf("catdb %s: sha256 %s, manifest says %s", c.File, got, c.SHA256)
	}
	return os.Rename(f.Name(), path)
}

func fileSHA(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
