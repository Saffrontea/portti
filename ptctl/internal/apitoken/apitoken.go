// Package apitoken keeps a service's API tokens (ptctl's, ptauth's): every
// credential a person or a program presents to the service's API is one of
// them, with an id, a name, a role, who issued it, an optional expiry and
// when it was last used. None is special: each can be listed, issued and
// revoked the same way, and the first one is issued on the host (Main, the
// `token` subcommand: whoever is root there owns the service anyway).
//
// A token is "portti_<id>_<43 base64url chars>" (256 random bits). The store
// keeps its SHA-384, never the token: the id finds the entry, the hash is
// compared in constant time. The token is shown once, when it is issued.
//
// The store is one JSON file (0600) written atomically; writers hold an
// exclusive flock(2) on <file>.lock, so the host command and the running
// service can both change it. The service notices a change made by another
// process on its next lookup (OnExternal) and reloads.
package apitoken

import (
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// Token is what the store says about one token (never the token itself).
type Token struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
	// CreatedBy: who issued it: "host" (the token command), "token:<id>"
	// (a token of this service), or what the caller names (a relay, e.g.
	// "ptctl:token:<id>")
	CreatedBy string     `json:"created_by"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	LastUsed  *time.Time `json:"last_used_at,omitempty"` // to the minute
}

// Expired: whether the token no longer works at now.
func (t Token) Expired(now time.Time) bool { return t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) }

type entry struct {
	Token
	SHA384 string `json:"sha384"`
}

type file struct {
	Tokens []entry `json:"tokens"`
}

var (
	// ErrFormat: not a token of this kind at all.
	ErrFormat = errors.New("not an API token")
	// ErrUnknown: no such token (never issued, or revoked).
	ErrUnknown = errors.New("no such token (revoked?)")
	// ErrSecret: the id exists, the rest is wrong.
	ErrSecret  = errors.New("wrong token")
	ErrExpired = errors.New("token expired")
)

var (
	tokenRe = regexp.MustCompile(`^portti_(t[0-9a-f]{12})_[A-Za-z0-9_-]{43}$`)
	idRe    = regexp.MustCompile(`^t[0-9a-f]{12}$`)
)

// ValidID: whether s has the form of a token id.
func ValidID(s string) bool { return idRe.MatchString(s) }

// ParseID: the id a token names (no lookup).
func ParseID(secret string) (string, bool) {
	m := tokenRe.FindStringSubmatch(secret)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func hash(secret string) string {
	h := sha512.Sum384([]byte(secret))
	return hex.EncodeToString(h[:])
}

// Fingerprint ties repeated uses of a token that is not in the store
// together, for an audit record: the first 12 hex digits of its SHA-384.
func Fingerprint(secret string) string { return hash(secret)[:12] }

// Store is one service's tokens.
type Store struct {
	path  string
	roles []string

	// OnExternal, when set, hears of tokens another process (the host
	// command) added or removed, when this one notices. It must not call
	// the store.
	OnExternal func(added, removed []Token)

	mu      sync.Mutex
	loaded  bool
	byID    map[string]entry
	stamp   os.FileInfo
	used    map[string]time.Time // last uses not written yet
	flushed time.Time
}

// Open opens (creating it if need be) the store at path, for tokens of the
// given roles.
func Open(path string, roles ...string) (*Store, error) {
	if len(roles) == 0 {
		return nil, errors.New("apitoken: no roles")
	}
	s := &Store{path: path, roles: roles, byID: map[string]entry{}, used: map[string]time.Time{}}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Roles: the roles this store issues.
func (s *Store) Roles() []string { return slices.Clone(s.roles) }

// lock takes the cross-process lock (exclusive or shared); the caller
// closes the returned file to release it.
func (s *Store) lock(how int) (*os.File, error) {
	f, err := os.OpenFile(s.path+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := s.ownLikeDir(f); err != nil {
		f.Close()
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// load rereads the file when it is not the one read last. s.mu held.
func (s *Store) load() error {
	st, err := os.Stat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		if s.loaded && len(s.byID) > 0 {
			return fmt.Errorf("%s: gone", s.path)
		}
		s.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	if s.stamp != nil && os.SameFile(s.stamp, st) && st.ModTime().Equal(s.stamp.ModTime()) && st.Size() == s.stamp.Size() {
		return nil
	}
	l, err := s.lock(syscall.LOCK_SH)
	if err != nil {
		return err
	}
	defer l.Close()
	return s.read()
}

// ownLikeDir gives f the owner of the store's directory when root writes
// (the host command), so a service that runs as its own user can still
// read and replace the file.
func (s *Store) ownLikeDir(f *os.File) error {
	if os.Geteuid() != 0 {
		return nil
	}
	st, err := os.Stat(filepath.Dir(s.path))
	if err != nil {
		return err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return f.Chown(int(sys.Uid), int(sys.Gid))
}

// read reads the file (lock held) and reports what another process changed.
func (s *Store) read() error {
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	var d file
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	next := make(map[string]entry, len(d.Tokens))
	for _, e := range d.Tokens {
		if !ValidID(e.ID) || len(e.SHA384) != 96 || !slices.Contains(s.roles, e.Role) {
			return fmt.Errorf("%s: bad entry %q (role %q)", s.path, e.ID, e.Role)
		}
		next[e.ID] = e
	}
	if s.loaded && s.OnExternal != nil {
		var added, removed []Token
		for id, e := range next {
			if _, ok := s.byID[id]; !ok {
				added = append(added, e.Token)
			}
		}
		for id, e := range s.byID {
			if _, ok := next[id]; !ok {
				removed = append(removed, e.Token)
			}
		}
		if len(added)+len(removed) > 0 {
			byID := func(a, b Token) int { return strings.Compare(a.ID, b.ID) }
			slices.SortFunc(added, byID)
			slices.SortFunc(removed, byID)
			s.OnExternal(added, removed)
		}
	}
	s.byID, s.stamp, s.loaded = next, st, true
	return nil
}

// update changes the store under the cross-process lock: the file is
// reread first, so a change made meanwhile elsewhere is kept.
func (s *Store) update(fn func(m map[string]entry) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.lock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer l.Close()
	s.stamp = nil
	if err := s.read(); err != nil {
		return err
	}
	next := make(map[string]entry, len(s.byID)+1)
	for id, e := range s.byID {
		if t, ok := s.used[id]; ok && (e.LastUsed == nil || t.After(*e.LastUsed)) {
			e.LastUsed = &t
		}
		next[id] = e
	}
	if err := fn(next); err != nil {
		return err
	}
	if err := s.write(next); err != nil {
		return err
	}
	clear(s.used)
	return nil
}

func (s *Store) write(m map[string]entry) error {
	d := file{Tokens: make([]entry, 0, len(m))}
	for _, e := range m {
		d.Tokens = append(d.Tokens, e)
	}
	sort.Slice(d.Tokens, func(i, j int) bool { return d.Tokens[i].ID < d.Tokens[j].ID })
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".tokens-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := s.ownLikeDir(tmp); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path); err != nil {
		return err
	}
	if dir, err := os.Open(filepath.Dir(s.path)); err == nil {
		dir.Sync()
		dir.Close()
	}
	st, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	s.byID, s.stamp = m, st
	return nil
}

// Verify finds the token secret names. With ErrSecret and ErrExpired the
// token it named is returned too (so the refusal can name it), with
// ErrUnknown its id.
func (s *Store) Verify(secret string, now time.Time) (Token, error) {
	id, ok := ParseID(secret)
	if !ok {
		return Token{}, ErrFormat
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return Token{ID: id}, err
	}
	e, ok := s.byID[id]
	if !ok {
		return Token{ID: id}, ErrUnknown
	}
	if subtle.ConstantTimeCompare([]byte(hash(secret)), []byte(e.SHA384)) != 1 {
		return e.Token, ErrSecret
	}
	if e.Expired(now) {
		return e.Token, ErrExpired
	}
	t := now.UTC().Truncate(time.Minute)
	if e.LastUsed == nil || t.After(*e.LastUsed) {
		if u, ok := s.used[id]; !ok || t.After(u) {
			s.used[id] = t
		}
	}
	return e.Token, nil
}

// Flush writes pending last-use times, at most every d (call it from a
// ticker; a crash loses at most that much).
func (s *Store) Flush(now time.Time, d time.Duration) error {
	s.mu.Lock()
	pending := len(s.used) > 0 && now.Sub(s.flushed) >= d
	s.mu.Unlock()
	if !pending {
		return nil
	}
	err := s.update(func(map[string]entry) error { return nil })
	s.mu.Lock()
	s.flushed = now
	s.mu.Unlock()
	return err
}

// FlushEvery runs Flush every d until stop is closed (then once more).
func (s *Store) FlushEvery(d time.Duration, stop <-chan struct{}, logf func(string, ...any)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case now := <-t.C:
			if err := s.Flush(now, d); err != nil && logf != nil {
				logf("tokens: last use not written: %v", err)
			}
		case <-stop:
			s.Flush(time.Now().Add(d), d)
			return
		}
	}
}

// List: every token, oldest first, with its last use as known now.
func (s *Store) List() ([]Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return nil, err
	}
	out := make([]Token, 0, len(s.byID))
	for id, e := range s.byID {
		t := e.Token
		if u, ok := s.used[id]; ok {
			t.LastUsed = &u
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Get: one token by id.
func (s *Store) Get(id string) (Token, bool, error) {
	list, err := s.List()
	if err != nil {
		return Token{}, false, err
	}
	for _, t := range list {
		if t.ID == id {
			return t, true, nil
		}
	}
	return Token{}, false, nil
}

// ValidName: 1..64 printable characters, no surrounding space.
func ValidName(n string) bool {
	if n == "" || len(n) > 64 || !utf8.ValidString(n) || strings.TrimSpace(n) != n {
		return false
	}
	for _, r := range n {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// Create issues a token. The returned secret is the only copy.
func (s *Store) Create(name, role, by string, expires *time.Time, now time.Time) (Token, string, error) {
	if !ValidName(name) {
		return Token{}, "", errors.New("name: 1..64 printable characters")
	}
	if !slices.Contains(s.roles, role) {
		return Token{}, "", fmt.Errorf("role must be one of %s", strings.Join(s.roles, ", "))
	}
	if by == "" || len(by) > 128 {
		return Token{}, "", errors.New("created_by: 1..128 characters")
	}
	if expires != nil && !expires.After(now) {
		return Token{}, "", errors.New("expires_at is not in the future")
	}
	var idb [6]byte
	var sec [32]byte
	rand.Read(idb[:])
	rand.Read(sec[:])
	id := "t" + hex.EncodeToString(idb[:])
	secret := "portti_" + id + "_" + base64.RawURLEncoding.EncodeToString(sec[:])
	t := Token{ID: id, Name: name, Role: role, CreatedAt: now.UTC().Truncate(time.Second), CreatedBy: by}
	if expires != nil {
		e := expires.UTC().Truncate(time.Second)
		t.ExpiresAt = &e
	}
	err := s.update(func(m map[string]entry) error {
		if _, dup := m[id]; dup {
			return errors.New("token id collision; try again")
		}
		m[id] = entry{Token: t, SHA384: hash(secret)}
		return nil
	})
	if err != nil {
		return Token{}, "", err
	}
	return t, secret, nil
}

// Delete revokes a token (at once, for every process using the store).
// guard, when set, sees the tokens that would remain and can refuse.
func (s *Store) Delete(id string, guard func(remaining []Token) error) (Token, bool, error) {
	var gone Token
	found := false
	err := s.update(func(m map[string]entry) error {
		e, ok := m[id]
		if !ok {
			return nil
		}
		if guard != nil {
			rest := make([]Token, 0, len(m)-1)
			for k, o := range m {
				if k != id {
					rest = append(rest, o.Token)
				}
			}
			if err := guard(rest); err != nil {
				return err
			}
		}
		delete(m, id)
		gone, found = e.Token, true
		return nil
	})
	return gone, found, err
}

// Usable: whether one token of role works at now (a guard for Delete: the
// last admin token is not revoked over the API).
func Usable(list []Token, role string, now time.Time) bool {
	for _, t := range list {
		if t.Role == role && !t.Expired(now) {
			return true
		}
	}
	return false
}
