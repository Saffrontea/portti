package policy

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
)

// TestRustVectors checks this mirror against ptproxy's decisions: vectors
// written by ptproxy's src/proptests.rs (PORTTI_VECTORS_OUT=f cargo test vectors),
// read from $PORTTI_VECTORS. Skipped without it.
func TestRustVectors(t *testing.T) {
	path := os.Getenv("PORTTI_VECTORS")
	if path == "" {
		t.Skip("PORTTI_VECTORS not set")
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(nil, 1<<20)
	n, bad := 0, 0
	for sc.Scan() {
		var v struct {
			Kind    string            `json:"kind"`
			Proto   string            `json:"proto"`
			Port    int               `json:"port"`
			OK      bool              `json:"ok"`
			Policy  json.RawMessage   `json:"policy"`
			Host    string            `json:"host"`
			Path    string            `json:"path"`
			Method  string            `json:"method"`
			Headers map[string]string `json:"headers"`
			User    string            `json:"user"`
			Action  string            `json:"action"`
			Rule    string            `json:"rule"`
			Inner   bool              `json:"inner"`
			// kind "path": canonical_path / canonical_pattern of Path
			Canonical    string `json:"canonical"`
			Error        bool   `json:"error"`
			Pattern      string `json:"pattern"`
			PatternError bool   `json:"pattern_error"`
		}
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		n++
		if v.Kind == "path" {
			c, err := CanonicalPath(v.Path)
			pc, perr := CanonicalPattern(v.Path)
			if c != v.Canonical || (err != nil) != v.Error || pc != v.Pattern || (perr != nil) != v.PatternError {
				bad++
				if bad <= 5 {
					t.Errorf("#%d path %q: Go %q/%v pattern %q/%v, ptproxy %q/%v pattern %q/%v", n, v.Path, c, err, pc, perr,
						v.Canonical, v.Error, v.Pattern, v.PatternError)
				}
			}
			continue
		}
		p, err := Parse(v.Policy)
		if err != nil {
			bad++
			if bad <= 5 {
				t.Errorf("#%d: Go rejects a policy ptproxy accepts: %v\n  %s", n, err, v.Policy)
			}
			continue
		}
		o := p.OrgByID("oaaa")
		var u *User
		if v.User != "" {
			u = o.User(v.User)
		}
		if v.Kind == "app" {
			a, r, ok := EvaluateApp(o, v.Host, v.Proto, v.Port, u)
			if string(a) != v.Action || r != v.Rule || ok != v.OK {
				bad++
				if bad <= 5 {
					t.Errorf("#%d app %s %s/%d user %q: Go %s/%s/%v, ptproxy %s/%s/%v\n  %s", n, v.Host, v.Proto, v.Port, v.User, a, r, ok, v.Action, v.Rule, v.OK, v.Policy)
				}
			}
			continue
		}
		var hs map[string][]string // one field line each, as ptproxy's H
		if v.Headers != nil {
			hs = map[string][]string{}
			for k, x := range v.Headers {
				hs[k] = []string{x}
			}
		}
		d := p.Scope(o).Evaluate(v.Host, HostCats{}, Req{Path: v.Path, Method: v.Method, Headers: hs}, u)
		if string(d.Action) != v.Action || d.Rule != v.Rule || d.Inner != v.Inner {
			bad++
			if bad <= 5 {
				t.Errorf("#%d host %q path %q method %q headers %v user %q: Go %s/%s inner=%v, ptproxy %s/%s inner=%v\n  %s",
					n, v.Host, v.Path, v.Method, v.Headers, v.User, d.Action, d.Rule, d.Inner, v.Action, v.Rule, v.Inner, v.Policy)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d vectors, %d differ", n, bad)
	if n == 0 {
		t.Fatal("no vectors")
	}
}
