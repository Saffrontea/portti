package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultAccessTTL  = 10 * time.Minute
	DefaultRefreshTTL = 8 * time.Hour

	failWindow = 5 * time.Minute
	failLimit  = 5 // failures per window, per channel and per user
)

var (
	ErrDenied    = errors.New("authentication failed")
	ErrThrottled = errors.New("too many failed attempts; try again later")
	ErrMethod    = errors.New("unknown authentication method")
)

// Result is what a gateway gets back from login/refresh.
type Result struct {
	User           string    `json:"user"`
	AccessToken    string    `json:"access_token"`
	ExpiresAt      time.Time `json:"expires_at"`
	RefreshToken   string    `json:"refresh_token,omitempty"`
	RefreshExpires time.Time `json:"refresh_expires_at,omitzero"`
	// Relative lifetimes in seconds, for clients that would rather not parse dates.
	ExpiresIn        int64 `json:"expires_in"`
	RefreshExpiresIn int64 `json:"refresh_expires_in,omitempty"`
}

type Service struct {
	Store      *Store
	Signer     *Signer
	AccessTTL  time.Duration
	RefreshTTL time.Duration // portal sessions (channel-bound)
	// Native IdP: identity token lifetime and client session lifetime.
	IDTTL         time.Duration
	IdPSessionTTL time.Duration
	ConsoleTTL    time.Duration // console tokens (ptctl's admin API)
	// ConsoleSessionTTL: a console session's absolute lifetime.
	ConsoleSessionTTL time.Duration
	Now               func() time.Time

	backends map[string]Backend
	subjects map[string]SubjectVerifier // subject_token_type -> verifier

	mu    sync.Mutex
	fails map[string][]time.Time // "chn:<channel>" / "user:<name>" -> failure times
	// tries being verified now, per key: they count against failLimit, so
	// parallel tries cannot all pass the check before any failure is noted
	inflight map[string]int
	// verify bounds the secret checks running at once (PBKDF2 is CPU work
	// by design): one per CPU
	verify chan struct{}
}

func NewService(st *Store, sg *Signer, backends ...Backend) *Service {
	s := &Service{Store: st, Signer: sg, AccessTTL: DefaultAccessTTL, RefreshTTL: DefaultRefreshTTL,
		IDTTL: DefaultIDTTL, IdPSessionTTL: DefaultIdPSessionTTL, ConsoleTTL: DefaultConsoleTTL, ConsoleSessionTTL: DefaultConsoleSessionTTL,
		Now: time.Now, backends: map[string]Backend{}, subjects: map[string]SubjectVerifier{}, fails: map[string][]time.Time{},
		inflight: map[string]int{}, verify: make(chan struct{}, max(1, runtime.NumCPU()))}
	s.RegisterSubject(NativeIDVerifier{Signer: sg})
	for _, b := range backends {
		s.backends[b.Method()] = b
	}
	return s
}

func (s *Service) Backend(method string) (Backend, bool) {
	b, ok := s.backends[method]
	return b, ok
}

func (s *Service) Methods() []string {
	out := make([]string, 0, len(s.backends))
	for m := range s.backends {
		out = append(out, m)
	}
	return out
}

// ParseChannel validates and normalizes a channel: what a gateway can vouch
// for about where traffic came from. ptauth binds sessions and tokens to it
// and never interprets it further.
//
//	wg:<base64 X25519 key>  WireGuard peer (cryptographically bound)
//	ip:<IPv4>               bare source address (weak; gateway policy decides
//	                        whether it may carry a user at all)
func ParseChannel(ch string) (string, error) {
	kind, v, _ := strings.Cut(ch, ":")
	switch kind {
	case "wg":
		k, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(k) != 32 {
			return "", fmt.Errorf("channel %q: wg key must be 32 bytes, base64", ch)
		}
		return "wg:" + base64.StdEncoding.EncodeToString(k), nil
	case "ip":
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() {
			return "", fmt.Errorf("channel %q: must be an IPv4 address", ch)
		}
		return "ip:" + a.String(), nil
	}
	return "", fmt.Errorf("channel %q: unknown kind (want wg: or ip:)", ch)
}

// throttled reports whether any key is over the limit; prunes old entries.
func (s *Service) throttled(now time.Time, keys ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.throttledLocked(now, keys...)
}

// reserve takes one try on every key, or none when any key is at the limit
// (failures in the window + tries in flight). Every reserve is followed by
// one settle.
func (s *Service) reserve(now time.Time, keys ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if s.throttledLocked(now, k) || len(s.fails[k])+s.inflight[k] >= failLimit {
			return false
		}
	}
	for _, k := range keys {
		s.inflight[k]++
	}
	return true
}

// settle ends a try reserved on keys, noting a failure on failed (a subset).
func (s *Service) settle(now time.Time, keys, failed []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		if s.inflight[k]--; s.inflight[k] <= 0 {
			delete(s.inflight, k)
		}
	}
	for _, k := range failed {
		s.fails[k] = append(s.fails[k], now)
	}
}

// authenticate checks a secret once a verification slot is free (or the
// request is gone).
func (s *Service) authenticate(ctx context.Context, b Backend, user, secret string) (bool, error) {
	select {
	case s.verify <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-s.verify }()
	return b.Authenticate(ctx, user, secret)
}

func (s *Service) throttledLocked(now time.Time, keys ...string) bool {
	over := false
	for _, k := range keys {
		kept := s.fails[k][:0]
		for _, t := range s.fails[k] {
			if now.Sub(t) < failWindow {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(s.fails, k)
		} else {
			s.fails[k] = kept
		}
		if len(kept) >= failLimit {
			over = true
		}
	}
	return over
}

func (s *Service) fail(now time.Time, keys ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range keys {
		s.fails[k] = append(s.fails[k], now)
	}
}

// Throttle is one throttling key with failures still inside the window:
// "chn:<channel>" (gateway logins), "src:<source>" (IdP and console logins),
// "user:<id>" or "typed:<name of nobody>".
type Throttle struct {
	Key      string    `json:"key"`
	Failures int       `json:"failures"`
	Blocked  bool      `json:"blocked"`
	Until    time.Time `json:"until"` // blocked: when logins are let through again; else when the last failure expires
}

// Throttles lists the keys that have failures inside the window, sorted by key.
func (s *Service) Throttles() []Throttle {
	now := s.Now()
	s.mu.Lock()
	keys := make([]string, 0, len(s.fails))
	for k := range s.fails {
		keys = append(keys, k)
	}
	s.mu.Unlock()
	sort.Strings(keys)
	out := []Throttle{}
	for _, k := range keys {
		s.throttled(now, k) // prunes
		s.mu.Lock()
		ts := s.fails[k]
		if len(ts) > 0 {
			t := Throttle{Key: k, Failures: len(ts), Blocked: len(ts) >= failLimit, Until: ts[len(ts)-1].Add(failWindow)}
			if t.Blocked {
				t.Until = ts[len(ts)-failLimit].Add(failWindow)
			}
			out = append(out, t)
		}
		s.mu.Unlock()
	}
	return out
}

// ClearThrottles forgets the failures of the given keys (an operator lifting
// a lockout). It returns the keys that had any.
func (s *Service) ClearThrottles(keys []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cleared := []string{}
	for _, k := range keys {
		if _, ok := s.fails[k]; ok {
			delete(s.fails, k)
			cleared = append(cleared, k)
		}
	}
	return cleared
}

// UnknownLogin is the user callers send for a login name that resolves to
// nobody (never the typed text: it could be another org's user id). No user
// has it (the policy refuses it as an id).
const UnknownLogin = "unknown"

// userKey is the per-user throttling key: the user's id when the name was
// resolved (a person's account, however it was typed), else what was typed
// (so names of nobody are throttled like real ones, each on its own: no
// shared bucket, and no difference that tells which names exist).
func userKey(user, typed string) string {
	if user == UnknownLogin {
		return "typed:" + typed
	}
	return "user:" + user
}

// Login verifies a secret with the named backend and issues an access token
// bound to channel, plus a refresh token when withRefresh is set.
//
// user is the user's id, or UnknownLogin when the name typed resolved to
// nobody; typed is what was typed (throttling, see userKey; "" = user).
func (s *Service) Login(ctx context.Context, method, user, typed, secret, channel string, withRefresh bool) (*Result, error) {
	ch, err := ParseChannel(channel)
	if err != nil {
		return nil, err
	}
	b, ok := s.backends[method]
	if !ok {
		return nil, ErrMethod
	}
	now := s.Now()
	keys := []string{"chn:" + ch, userKey(user, typed)}
	// the try is reserved before the secret is checked (in-flight tries count)
	if !s.reserve(now, keys...) {
		return nil, ErrThrottled
	}
	var failed []string
	defer func() { s.settle(now, keys, failed) }()
	if !ValidName(user) {
		failed = keys[:1] // the chn: key only
		return nil, ErrDenied
	}
	ok, err = s.authenticate(ctx, b, user, secret)
	if err != nil {
		return nil, fmt.Errorf("%s backend: %w", method, err)
	}
	if !ok {
		failed = keys
		return nil, ErrDenied
	}
	return s.issue(user, ch, []string{method}, withRefresh, now, now, now.Add(s.RefreshTTL))
}

// Refresh rotates a refresh token. It must be presented over the channel it
// was issued to; a mismatch burns it (the old one is already removed).
func (s *Service) Refresh(refresh, channel string) (*Result, error) {
	ch, err := ParseChannel(channel)
	if err != nil {
		return nil, err
	}
	now := s.Now()
	sess, ok, err := s.Store.TakeSession(refresh, now)
	if err != nil {
		return nil, err
	}
	if !ok || sess.Channel != ch {
		return nil, ErrDenied
	}
	// Same absolute lifetime as the login it came from: rotation never extends it.
	return s.issue(sess.User, ch, sess.Amr, true, now, sess.Created, sess.Expires)
}

func (s *Service) Logout(refresh string) error {
	_, _, err := s.Store.TakeSession(refresh, s.Now())
	return err
}

func (s *Service) issue(user, ch string, amr []string, withRefresh bool, now, created, rexp time.Time) (*Result, error) {
	jti := make([]byte, 12)
	rand.Read(jti)
	exp := now.Add(s.AccessTTL)
	if withRefresh && rexp.Before(exp) {
		exp = rexp // an access token never outlives its session
	}
	at, err := s.Signer.Sign(Claims{Iss: Issuer, Sub: user, Cnf: &Cnf{Chn: ch}, Amr: amr, Acr: "user", Iat: now.Unix(), Exp: exp.Unix(), Jti: hex.EncodeToString(jti)})
	if err != nil {
		return nil, err
	}
	r := &Result{User: user, AccessToken: at, ExpiresAt: time.Unix(exp.Unix(), 0).UTC(), ExpiresIn: exp.Unix() - now.Unix()}
	if withRefresh {
		raw := make([]byte, 32)
		rand.Read(raw)
		rt := hex.EncodeToString(raw)
		if err := s.Store.AddSession(rt, Session{User: user, Channel: ch, Amr: amr, Created: created.UTC(), Expires: rexp.UTC()}, now); err != nil {
			return nil, err
		}
		r.RefreshToken, r.RefreshExpires = rt, rexp.UTC()
		r.RefreshExpiresIn = rexp.Unix() - now.Unix()
	}
	return r, nil
}
