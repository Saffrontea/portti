package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecordLogRotation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "fw.log")
	l, err := openRecordLog(p)
	if err != nil {
		t.Fatal(err)
	}
	l.write([]byte("a\n"))
	if err := l.reopenIfMoved(); err != nil { // same file: nothing to do
		t.Fatal(err)
	}
	os.Rename(p, p+".0")   // newsyslog
	l.write([]byte("b\n")) // before the check: still the old file
	if err := l.reopenIfMoved(); err != nil {
		t.Fatal(err)
	}
	l.write([]byte("c\n"))
	old, _ := os.ReadFile(p + ".0")
	cur, _ := os.ReadFile(p)
	if string(old) != "a\nb\n" || string(cur) != "c\n" {
		t.Fatalf("old %q new %q", old, cur)
	}
}
