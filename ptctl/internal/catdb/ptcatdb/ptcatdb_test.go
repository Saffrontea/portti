package ptcatdb

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"

	"portti/ptctl/internal/catdb"
	"portti/ptctl/internal/policy"
)

func feed(t *testing.T, dir string, files map[string]string) string {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	p := filepath.Join(dir, "feed.tar.gz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// The wrapper end to end: build (Go's tar writer: real ustar), open,
// classify with a policy's spec, policy validation through Checker.
func TestBuildOpenClassify(t *testing.T) {
	dir := t.TempDir()
	f := feed(t, dir, map[string]string{
		"blacklists/gambling/domains":        "casino.example\nlotto.example\n",
		"blacklists/social_networks/domains": "social.example\n",
	})
	m, err := Build(f, filepath.Join(dir, "out"), []catdb.Correction{{Host: "ok.casino.example", Categories: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	if m.Categories["gambling"].Entries != 3 || len(m.Version) != 16 {
		t.Fatalf("manifest %+v", m)
	}
	db, err := Open(filepath.Join(dir, "out", m.Version))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	policy.Categories = Checker{}
	defer func() { policy.Categories = nil }()
	p, err := policy.Parse([]byte(`{"default":"allow","site_aliases":[["casino.example","casino.test"]],
		"rules":[{"name":"g","action":"block","categories":["gambling"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"www.casino.test": "g", "ok.casino.example": "default", "social.example": "default"} {
		hc, err := db.Classify(host, p.Ruleset.Spec(nil))
		if err != nil {
			t.Fatal(err)
		}
		if got := p.Ruleset.Evaluate(host, hc, policy.Req{}, nil).Rule; got != want {
			t.Errorf("%s: %s want %s (%+v)", host, got, want, hc)
		}
	}
	hc, _ := (*DB)(nil).Classify("casino.example", nil)
	if len(hc.Missing) == 0 {
		t.Error("no database: categories are missing", hc)
	}
	if _, err := policy.Parse([]byte(`{"default":"allow","rules":[{"name":"g","action":"block","categories":["nope"]}]}`)); err == nil {
		t.Error("unknown category accepted")
	}
	if _, err := policy.Parse([]byte(`{"default":"allow","site_aliases":[["only.example"]]}`)); err == nil {
		t.Error("bad alias group accepted (CheckSpec)")
	}
}
