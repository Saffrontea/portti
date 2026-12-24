package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreFailedWritePreservesState(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name   string
		change func(*Store) error
	}{
		{"set credential", func(s *Store) error {
			return s.SetCredential("alice", KindOrg, "password", json.RawMessage(`"new"`))
		}},
		{"delete credential", func(s *Store) error {
			_, err := s.DeleteCredential("alice", "password")
			return err
		}},
		{"delete user", func(s *Store) error {
			_, err := s.DeleteUser("alice")
			return err
		}},
		{"add session", func(s *Store) error {
			return s.AddSession("new", Session{User: "alice", Expires: now.Add(time.Hour)}, now)
		}},
		{"take session", func(s *Store) error {
			_, _, err := s.TakeSession("old", now)
			return err
		}},
		{"revoke", func(s *Store) error {
			_, err := s.Revoke("alice")
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.json")
			s, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.SetCredential("alice", KindOrg, "password", json.RawMessage(`"old"`)); err != nil {
				t.Fatal(err)
			}
			if err := s.AddSession("old", Session{User: "alice", Expires: now.Add(time.Hour)}, now); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// Force rename to fail even when running as root.
			s.path = filepath.Dir(path)
			if err := tc.change(s); err == nil {
				t.Fatal("expected save failure")
			}
			after, err := json.MarshalIndent(s.d, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("failed write changed in-memory state: %s", after)
			}
		})
	}
}

func TestKinds(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetCredential("alice", KindOrg, "password", json.RawMessage(`"x"`)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCredential("alice", KindOperator, "token", json.RawMessage(`"y"`)); !errors.Is(err, ErrOtherKind) {
		t.Errorf("another kind: %v", err)
	}
	if err := s.SetCredential("bob", "", "token", json.RawMessage(`"y"`)); err == nil {
		t.Error("no kind")
	}
	if s.Kind("alice") != KindOrg || len(s.Users(time.Now(), KindOperator)) != 0 || len(s.Users(time.Now(), KindOrg)) != 1 {
		t.Error("kind")
	}
	// gone with the last credential; a new user of that id may be of either kind
	s.DeleteCredential("alice", "password")
	if s.Kind("alice") != "" {
		t.Error("kind kept")
	}
	// a file with credentials and no kind is refused (secure default: no guessing)
	os.WriteFile(path, []byte(`{"credentials":{"carol":{"password":"x"}},"sessions":{}}`), 0o600)
	if _, err := OpenStore(path); err == nil || !strings.Contains(err.Error(), "no kind") {
		t.Errorf("store without kinds: %v", err)
	}
}
