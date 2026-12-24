// Package catview reads ptctl's URL category database where ptctl publishes
// it (<dir>/current names the version directory), without building or
// changing it: ptorg mounts ptctl's catdb directory read-only and classifies
// hosts for its orgs' lookups and policy tests.
package catview

import (
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/catdb/ptcatdb"
	"portti/ptctl/internal/policy"
)

var versionRe = regexp.MustCompile(`^[0-9a-f]{16}$`)

type View struct {
	dir string

	mu       sync.RWMutex
	db       *ptcatdb.DB
	manifest *catdb.Manifest
	checked  time.Time
}

func Open(dir string) *View {
	v := &View{dir: dir}
	v.refresh()
	return v
}

// refresh opens the version `current` names when it changed (checked at
// most every 10 s).
func (v *View) refresh() {
	v.mu.Lock()
	defer v.mu.Unlock()
	if time.Since(v.checked) < 10*time.Second && v.db != nil {
		return
	}
	v.checked = time.Now()
	b, err := os.ReadFile(filepath.Join(v.dir, "current"))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || v.db != nil {
			log.Printf("catview: %v", err)
		}
		return
	}
	ver := strings.TrimSpace(string(b))
	if !versionRe.MatchString(ver) || (v.manifest != nil && v.manifest.Version == ver) {
		return
	}
	m, err := ptcatdb.ReadManifest(filepath.Join(v.dir, ver))
	if err != nil {
		log.Printf("catview: %v", err)
		return
	}
	db, err := ptcatdb.Open(filepath.Join(v.dir, ver))
	if err != nil {
		log.Printf("catview: %v", err)
		return
	}
	old := v.db
	v.db, v.manifest = db, m
	old.Close() // readers hold mu.RLock for their call
	log.Printf("catview: category database %s (%d categories)", m.Version, len(m.Categories))
}

// Classify a host under a ruleset of p (global aliases from p's top level).
func (v *View) Classify(p *policy.Policy, rs *policy.Ruleset, host string) (policy.HostCats, error) {
	v.refresh()
	var global [][]string
	if rs != &p.Ruleset {
		global = p.SiteAliases
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.db.Classify(host, rs.Spec(global))
}

// Info: the taxonomy and the database in use.
func (v *View) Info() map[string]any {
	v.refresh()
	v.mu.RLock()
	defer v.mu.RUnlock()
	var info json.RawMessage
	if v.db != nil {
		info, _ = v.db.Info()
	}
	return map[string]any{"taxonomy": ptcatdb.Taxonomy(), "db": v.manifest, "storage": info,
		"attribution": "Domain lists: UT1 blacklists, Université Toulouse Capitole (https://dsi.ut-capitole.fr/blacklists/), CC BY-SA 4.0"}
}

// Version in use ("" = none).
func (v *View) Version() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.manifest == nil {
		return ""
	}
	return v.manifest.Version
}
