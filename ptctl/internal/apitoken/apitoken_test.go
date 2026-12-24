package apitoken

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	s, err := Open(path, "admin", "agent")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	tok, secret, err := s.Create("ops: kaori", "admin", "host", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := ParseID(secret); !ok || id != tok.ID {
		t.Fatalf("secret %q does not name %s", secret, tok.ID)
	}
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, []byte(secret)) || bytes.Contains(b, []byte(secret[len(secret)-43:])) {
		t.Fatal("the token is in the file")
	}
	if !bytes.Contains(b, []byte(hash(secret))) || len(hash(secret)) != 96 {
		t.Fatal("no SHA-384 in the file")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode().Perm())
	}

	got, err := s.Verify(secret, now.Add(90*time.Second))
	if err != nil || got.ID != tok.ID || got.Role != "admin" {
		t.Fatalf("verify: %+v %v", got, err)
	}
	wrong := secret[:len(secret)-1] + map[bool]string{true: "B", false: "A"}[strings.HasSuffix(secret, "A")]
	if got, err := s.Verify(wrong, now); !errors.Is(err, ErrSecret) || got.ID != tok.ID {
		t.Fatalf("wrong secret: %+v %v", got, err)
	}
	if _, err := s.Verify("admin-admin-admin-1", now); !errors.Is(err, ErrFormat) {
		t.Fatalf("not a token: %v", err)
	}
	if got, err := s.Verify("portti_t000000000000_"+strings.Repeat("A", 43), now); !errors.Is(err, ErrUnknown) || got.ID != "t000000000000" {
		t.Fatalf("unknown: %+v %v", got, err)
	}

	// last use: in memory at once, on disk after a flush
	list, _ := s.List()
	if len(list) != 1 || list[0].LastUsed == nil || !list[0].LastUsed.Equal(now.Add(time.Minute)) {
		t.Fatalf("last use: %+v", list)
	}
	if err := s.Flush(now.Add(2*time.Minute), time.Minute); err != nil {
		t.Fatal(err)
	}
	s2, _ := Open(path, "admin", "agent")
	if l, _ := s2.List(); l[0].LastUsed == nil {
		t.Fatal("last use not flushed")
	}

	// expiry
	exp := now.Add(time.Hour)
	ag, agSecret, err := s.Create("ptgw", "agent", "token:"+tok.ID, &exp, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(agSecret, now.Add(59*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Verify(agSecret, exp); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}

	// bad input
	for _, c := range []struct{ name, role, by string }{
		{"", "admin", "host"}, {" x", "admin", "host"}, {"a\nb", "admin", "host"},
		{strings.Repeat("x", 65), "admin", "host"}, {"x", "root", "host"}, {"x", "admin", ""},
	} {
		if _, _, err := s.Create(c.name, c.role, c.by, nil, now); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	past := now.Add(-time.Second)
	if _, _, err := s.Create("x", "admin", "host", &past, now); err == nil {
		t.Error("accepted an expiry in the past")
	}

	// another process (the host command) changes the store: noticed
	var added, removed []Token
	s.OnExternal = func(a, r []Token) { added, removed = append(added, a...), append(removed, r...) }
	host, _ := Open(path, "admin", "agent")
	h, hSecret, err := host.Create("bootstrap", "admin", "host", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := host.Delete(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Verify(hSecret, now); err != nil || got.ID != h.ID {
		t.Fatalf("host token: %+v %v", got, err)
	}
	if len(added) != 1 || added[0].ID != h.ID || len(removed) != 1 || removed[0].ID != ag.ID {
		t.Fatalf("external: +%v -%v", added, removed)
	}
	if _, err := s.Verify(agSecret, now); !errors.Is(err, ErrUnknown) {
		t.Fatalf("revoked on the host, still works here: %v", err)
	}

	// the guard keeps the last admin token
	guard := func(rest []Token) error {
		if !Usable(rest, "admin", now) {
			return errors.New("last admin token")
		}
		return nil
	}
	if _, found, err := s.Delete(h.ID, guard); err != nil || !found {
		t.Fatalf("delete one of two: %v %v", found, err)
	}
	if _, _, err := s.Delete(tok.ID, guard); err == nil {
		t.Fatal("deleted the last admin token")
	}
	if _, found, _ := s.Delete("t999999999999", guard); found {
		t.Fatal("deleted a token that is not there")
	}
}

func TestMain_(t *testing.T) {
	dir := t.TempDir()
	run := func(stdin string, args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		c := Main("ptctl", args, dir, []string{"admin", "agent"}, strings.NewReader(stdin), &out, &errb)
		return c, out.String(), errb.String()
	}
	c, secret, msg := run("", "create", "-role", "agent", "-name", "ptgw")
	if c != 0 || !strings.HasPrefix(secret, "portti_t") || !strings.Contains(msg, "issued") {
		t.Fatalf("create: %d %q %q", c, secret, msg)
	}
	id, _ := ParseID(strings.TrimSpace(secret))
	if c, out, _ := run(secret, "verify", "-role", "agent"); c != 0 || strings.TrimSpace(out) != id {
		t.Fatalf("verify: %d %q", c, out)
	}
	if c, _, _ := run(secret, "verify", "-role", "admin"); c == 0 {
		t.Fatal("verify passed for the wrong role")
	}
	if c, _, _ := run(secret, "verify", "-role", "agent", "-name", "ptgw2"); c == 0 {
		t.Fatal("verify passed for the wrong name")
	}
	if c, _, _ := run(secret, "verify", "-name", "ptgw"); c != 0 {
		t.Fatal("verify by name")
	}
	if c, out, _ := run("", "list"); c != 0 || !strings.Contains(out, id) || strings.Contains(out, strings.TrimSpace(secret)) {
		t.Fatalf("list: %d %q", c, out)
	}
	if c, _, _ := run("", "delete", id); c != 0 {
		t.Fatal("delete")
	}
	if c, _, _ := run(secret, "verify"); c == 0 {
		t.Fatal("verify passed after delete")
	}
	if c, _, _ := run("", "create", "-role", "root", "-name", "x"); c == 0 {
		t.Fatal("bad role accepted")
	}
}

// A store as the Rust side (ptlog's portti-apitoken) writes it reads here.
func TestReadsWhatRustWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens.json")
	secret := "portti_t0123456789ab_" + strings.Repeat("B", 43)
	os.WriteFile(path, []byte(`{
  "tokens": [
    {
      "id": "t0123456789ab",
      "name": "ptgw",
      "role": "agent",
      "created_at": "2026-12-23T10:44:22Z",
      "created_by": "host",
      "expires_at": "2027-01-22T10:44:22Z",
      "last_used_at": "2026-12-23T10:45:00Z",
      "sha384": "`+hash(secret)+`"
    }
  ]
}
`), 0o600)
	s, err := Open(path, "admin", "agent")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.Verify(secret, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
	if err != nil || tok.Name != "ptgw" || tok.ExpiresAt == nil {
		t.Fatalf("%+v %v", tok, err)
	}
	if _, err := s.Verify(secret, time.Date(2027, 1, 23, 0, 0, 0, 0, time.UTC)); !errors.Is(err, ErrExpired) {
		t.Fatal("expiry from the Rust side not honoured")
	}
}
