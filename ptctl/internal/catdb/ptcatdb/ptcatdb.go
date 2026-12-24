// Package ptcatdb calls the ptcatdb Rust library (portti/catdb, C ABI) over cgo:
// build, open, classify, check. Build the library first:
// `cargo build --release` in portti/catdb (deploy-ptctl.sh does).
package ptcatdb

/*
#cgo CFLAGS: -I${SRCDIR}/../../../../catdb/include
#cgo LDFLAGS: ${SRCDIR}/../../../../catdb/target/release/libptcatdb.a -lm -lpthread
#cgo linux LDFLAGS: -ldl -lrt -lutil -lgcc_s
#cgo freebsd LDFLAGS: -lexecinfo -lrt -lutil -lgcc_s
#include <stdlib.h>
#include "ptcatdb.h"
*/
import "C"

import (
	"encoding/json"
	"errors"
	"sync"
	"unsafe"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/policy"
)

// call runs f with a C string of in and decodes its {"ok"|"error"} answer into out.
func answer(p *C.char, out any) error {
	if p == nil {
		return errors.New("ptcatdb: no answer")
	}
	defer C.ptcatdb_free(p)
	var r struct {
		OK    json.RawMessage `json:"ok"`
		Error *string         `json:"error"`
	}
	if err := json.Unmarshal([]byte(C.GoString(p)), &r); err != nil {
		return err
	}
	if r.Error != nil {
		return errors.New(*r.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(r.OK, out)
}

func cstr(s string) (*C.char, func()) {
	c := C.CString(s)
	return c, func() { C.free(unsafe.Pointer(c)) }
}

var (
	taxOnce sync.Once
	tax     []catdb.Category
	taxIDs  map[string]bool
)

// Taxonomy: the predefined categories (fixed; shipped in the library).
func Taxonomy() []catdb.Category {
	taxOnce.Do(func() {
		var t struct {
			Categories []catdb.Category `json:"categories"`
		}
		if err := json.Unmarshal([]byte(C.GoString(C.ptcatdb_taxonomy())), &t); err != nil {
			panic("ptcatdb taxonomy: " + err.Error())
		}
		tax = t.Categories
		taxIDs = map[string]bool{}
		for _, c := range tax {
			taxIDs[c.ID] = true
		}
	})
	return tax
}

// Build a version from a UT1 feed under outDir (named by content).
func Build(feed, outDir string, corr []catdb.Correction) (*catdb.Manifest, error) {
	if corr == nil {
		corr = []catdb.Correction{}
	}
	b, _ := json.Marshal(map[string]any{"feed": feed, "out_dir": outDir, "corrections": corr})
	c, free := cstr(string(b))
	defer free()
	var m catdb.Manifest
	return &m, answer(C.ptcatdb_build(c), &m)
}

func ReadManifest(dir string) (*catdb.Manifest, error) {
	c, free := cstr(dir)
	defer free()
	var m catdb.Manifest
	return &m, answer(C.ptcatdb_manifest(c), &m)
}

// DB is an open version (every category of it). Safe for concurrent use;
// Close only when no call is running.
type DB struct {
	h *C.ptcatdb_t
}

func Open(dir string) (*DB, error) {
	c, free := cstr(dir)
	defer free()
	var e *C.char
	h := C.ptcatdb_open(c, &e)
	if h == nil {
		msg := "ptcatdb: open failed"
		if e != nil {
			msg = C.GoString(e)
			C.ptcatdb_free(e)
		}
		return nil, errors.New(msg)
	}
	return &DB{h: h}, nil
}

func (d *DB) Close() {
	if d != nil && d.h != nil {
		C.ptcatdb_close(d.h)
		d.h = nil
	}
}

// Info: version, storage (heap|mmap), budget, categories held.
func (d *DB) Info() (json.RawMessage, error) {
	var v json.RawMessage
	return v, answer(C.ptcatdb_info(d.handle()), &v)
}

func (d *DB) handle() *C.ptcatdb_t {
	if d == nil {
		return nil
	}
	return d.h
}

// Classify a host under a ruleset's spec (policy Ruleset.Spec). d may be nil
// (no database: every category is missing).
func (d *DB) Classify(host string, spec []byte) (policy.HostCats, error) {
	if len(spec) == 0 {
		spec = []byte("{}")
	}
	b, _ := json.Marshal(map[string]any{"host": host, "spec": json.RawMessage(spec)})
	c, free := cstr(string(b))
	defer free()
	var hc policy.HostCats
	return hc, answer(C.ptcatdb_classify(d.handle(), c), &hc)
}

// List a page of a category's explicit entries.
func (d *DB) List(req catdb.BrowseReq) (*catdb.ListPage, error) {
	b, _ := json.Marshal(req)
	c, free := cstr(string(b))
	defer free()
	var p catdb.ListPage
	return &p, answer(C.ptcatdb_list(d.handle(), c), &p)
}

// Diff: a page of what changed in a category from old to new.
func Diff(old, new *DB, req catdb.BrowseReq) (*catdb.DiffPage, error) {
	b, _ := json.Marshal(req)
	c, free := cstr(string(b))
	defer free()
	var p catdb.DiffPage
	return &p, answer(C.ptcatdb_diff(old.handle(), new.handle(), c), &p)
}

// Checker validates policies' category parts (policy.Categories).
type Checker struct{}

func (Checker) Known(id string) bool {
	Taxonomy()
	return taxIDs[id]
}

func (Checker) CheckSpec(spec []byte) error {
	c, free := cstr(string(spec))
	defer free()
	return answer(C.ptcatdb_check_spec(c), nil)
}
