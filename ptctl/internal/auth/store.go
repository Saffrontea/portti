package auth

import (
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`) // same as policy names

func ValidName(s string) bool { return nameRe.MatchString(s) }

// Session is a refresh token's server-side state (keyed by its SHA-384, so
// the file never holds usable refresh tokens).
type Session struct {
	User    string    `json:"user"`
	Channel string    `json:"channel"`
	Amr     []string  `json:"amr"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// User kinds: whose users they are. An org user belongs to the org plane
// (ptorg manages it, gateways log it in); an operator is the operator
// plane's. A user's kind is set with its first credential and never
// changes; whoever manages one kind cannot touch the other.
const (
	KindOrg      = "org"
	KindOperator = "operator"
)

var ErrOtherKind = errors.New("a user of another kind")

type storeFile struct {
	// user -> method -> stored credential (backend-specific JSON)
	Credentials map[string]map[string]json.RawMessage `json:"credentials"`
	// user -> kind (every user with credentials has one)
	Kinds    map[string]string  `json:"kinds"`
	Sessions map[string]Session `json:"sessions"`
}

// Store persists credentials and sessions as one JSON file (0600), written
// atomically on every change. Small by design: one lab, few users.
type Store struct {
	path string
	mu   sync.RWMutex
	d    storeFile
}

func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, d: storeFile{Credentials: map[string]map[string]json.RawMessage{}, Kinds: map[string]string{}, Sessions: map[string]Session{}}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, s.saveLocked(s.d)
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.d); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if s.d.Credentials == nil {
		s.d.Credentials = map[string]map[string]json.RawMessage{}
	}
	if s.d.Kinds == nil {
		s.d.Kinds = map[string]string{}
	}
	for u := range s.d.Credentials {
		if k := s.d.Kinds[u]; k != KindOrg && k != KindOperator {
			return nil, fmt.Errorf("%s: user %s has credentials but no kind (org or operator)", path, u)
		}
	}
	if s.d.Sessions == nil {
		s.d.Sessions = map[string]Session{}
	}
	return s, nil
}

// clone copies the mutable maps before a transaction. The values themselves
// are replaced or removed, never modified by the transaction.
func (d storeFile) clone() storeFile {
	next := storeFile{Credentials: maps.Clone(d.Credentials), Kinds: maps.Clone(d.Kinds), Sessions: maps.Clone(d.Sessions)}
	for user, credentials := range d.Credentials {
		next.Credentials[user] = maps.Clone(credentials)
	}
	return next
}

// saveLocked publishes the candidate only after the disk write succeeds.
func (s *Store) saveLocked(next storeFile) error {
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), s.path); err != nil {
		return err
	}
	s.d = next
	return nil
}

func (s *Store) Credential(user, method string) (json.RawMessage, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.d.Credentials[user][method]
	return c, ok
}

// Kind of a user ("" = none: no credentials).
func (s *Store) Kind(user string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.d.Kinds[user]
}

// SetCredential sets a credential of a user of kind (a new user gets it;
// one of another kind: ErrOtherKind).
func (s *Store) SetCredential(user, kind, method string, c json.RawMessage) error {
	if !ValidName(user) {
		return fmt.Errorf("invalid user name %q", user)
	}
	if kind != KindOrg && kind != KindOperator {
		return fmt.Errorf("invalid user kind %q", kind)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.d.Kinds[user]; k != "" && k != kind {
		return ErrOtherKind
	}
	next := s.d.clone()
	next.Kinds[user] = kind
	if next.Credentials[user] == nil {
		next.Credentials[user] = map[string]json.RawMessage{}
	}
	next.Credentials[user][method] = c
	return s.saveLocked(next)
}

// DeleteCredential removes one method; reports whether it existed.
func (s *Store) DeleteCredential(user, method string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.d.Credentials[user][method]; !ok {
		return false, nil
	}
	next := s.d.clone()
	delete(next.Credentials[user], method)
	if len(next.Credentials[user]) == 0 {
		delete(next.Credentials, user)
		delete(next.Kinds, user)
	}
	return true, s.saveLocked(next)
}

// DeleteUser removes all credentials and sessions of user.
func (s *Store) DeleteUser(user string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.d.Credentials[user]
	next := s.d.clone()
	delete(next.Credentials, user)
	delete(next.Kinds, user)
	n := next.revoke(user)
	if !ok && n == 0 {
		return false, nil
	}
	return true, s.saveLocked(next)
}

type UserView struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Methods  []string `json:"methods"`
	Sessions int      `json:"sessions"`
}

// Users of kind ("" = every kind).
func (s *Store) Users(now time.Time, kind string) []UserView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess := map[string]int{}
	for _, v := range s.d.Sessions {
		if now.Before(v.Expires) {
			sess[v.User]++
		}
	}
	out := []UserView{}
	for u, m := range s.d.Credentials {
		if kind != "" && s.d.Kinds[u] != kind {
			continue
		}
		v := UserView{Name: u, Kind: s.d.Kinds[u], Methods: []string{}, Sessions: sess[u]}
		for k := range m {
			v.Methods = append(v.Methods, k)
		}
		sort.Strings(v.Methods)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func refreshKey(tok string) string {
	h := sha512.Sum384([]byte(tok))
	return hex.EncodeToString(h[:])
}

func (s *Store) AddSession(tok string, v Session, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.d.clone()
	next.prune(now)
	next.Sessions[refreshKey(tok)] = v
	return s.saveLocked(next)
}

// TakeSession removes and returns the session for a refresh token
// (rotation: a refresh token is good for exactly one use).
func (s *Store) TakeSession(tok string, now time.Time) (Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := refreshKey(tok)
	v, ok := s.d.Sessions[k]
	if !ok {
		return Session{}, false, nil
	}
	next := s.d.clone()
	delete(next.Sessions, k)
	next.prune(now)
	if err := s.saveLocked(next); err != nil {
		return Session{}, false, err
	}
	if !now.Before(v.Expires) {
		return Session{}, false, nil
	}
	return v, true, nil
}

// TakeSessionOn is TakeSession for sessions of one channel only: a token of
// another kind is neither returned nor spent.
func (s *Store) TakeSessionOn(tok, channel string, now time.Time) (Session, bool, error) {
	s.mu.Lock()
	v, ok := s.d.Sessions[refreshKey(tok)]
	s.mu.Unlock()
	if !ok || v.Channel != channel {
		return Session{}, false, nil
	}
	v, ok, err := s.TakeSession(tok, now)
	if !ok || err != nil || v.Channel != channel {
		return Session{}, false, err
	}
	return v, true, nil
}

// Revoke drops every session of user; returns how many.
func (s *Store) Revoke(user string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.d.clone()
	n := next.revoke(user)
	if n == 0 {
		return 0, nil
	}
	return n, s.saveLocked(next)
}

func (d *storeFile) revoke(user string) int {
	n := 0
	for k, v := range d.Sessions {
		if v.User == user {
			delete(d.Sessions, k)
			n++
		}
	}
	return n
}

func (d *storeFile) prune(now time.Time) {
	for k, v := range d.Sessions {
		if !now.Before(v.Expires) {
			delete(d.Sessions, k)
		}
	}
}
