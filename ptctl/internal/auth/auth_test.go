package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newSvc(t *testing.T) (*Service, *time.Time) {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	pw := NewPassword(st, 1000) // fast for tests
	svc := NewService(st, NewSigner(k), pw, &Token{Store: st})
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	svc.Now = func() time.Time { return now }
	c, err := pw.Enroll("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetCredential("alice", KindOrg, "password", c); err != nil {
		t.Fatal(err)
	}
	return svc, &now
}

func keys(s *Service) map[string]ed25519.PublicKey {
	return map[string]ed25519.PublicKey{s.Signer.Kid: s.Signer.Public()}
}

func TestTokenRoundTrip(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	sg := NewSigner(k)
	now := time.Unix(1_800_000_000, 0)
	tok, err := sg.Sign(Claims{Iss: Issuer, Sub: "alice", Cnf: &Cnf{Chn: "ip:10.1.0.10"}, Iat: now.Unix(), Exp: now.Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	ks := map[string]ed25519.PublicKey{sg.Kid: sg.Public()}
	c, err := Verify(tok, ks, now)
	if err != nil || c.Sub != "alice" || c.Channel() != "ip:10.1.0.10" {
		t.Fatalf("verify: %v %+v", err, c)
	}
	if _, err := Verify(tok, ks, now.Add(time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	// tamper with the payload
	p := strings.Split(tok, ".")
	forged, _ := sg.Sign(Claims{Iss: Issuer, Sub: "root", Cnf: &Cnf{Chn: "ip:10.1.0.10"}, Exp: now.Add(time.Minute).Unix()})
	if _, err := Verify(p[0]+"."+strings.Split(forged, ".")[1]+"."+p[2], ks, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("tampered: %v", err)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(tok, map[string]ed25519.PublicKey{sg.Kid: other.Public().(ed25519.PublicKey)}, now); !errors.Is(err, ErrSignature) {
		t.Fatalf("wrong key: %v", err)
	}
	if _, err := Verify("a.b", ks, now); !errors.Is(err, ErrMalformed) {
		t.Fatalf("malformed: %v", err)
	}
}

func TestChannels(t *testing.T) {
	key := "wg:" + strings.Repeat("A", 43) + "="
	for in, want := range map[string]string{
		key:             key,
		"ip:10.1.0.010": "", // leading zeros: rejected by netip
		"ip:10.1.0.10":  "ip:10.1.0.10",
		"ip:::1":        "",
		"wg:short":      "",
		"site:hq":       "",
		"10.1.0.10":     "",
	} {
		got, err := ParseChannel(in)
		if (err != nil) != (want == "") || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
}

func TestPasswordLogin(t *testing.T) {
	svc, now := newSvc(t)
	ctx := context.Background()
	r, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(r.AccessToken, keys(svc), *now)
	if err != nil || c.Sub != "alice" || c.Channel() != "ip:10.1.0.10" || c.Amr[0] != "password" {
		t.Fatalf("claims: %v %+v", err, c)
	}
	if r.RefreshToken == "" || !r.ExpiresAt.Equal(now.Add(DefaultAccessTTL)) {
		t.Fatalf("result: %+v", r)
	}
	for _, tc := range []struct{ user, pw string }{{"alice", "wrong"}, {"nobody", "correct horse"}, {"Bad Name", "x"}} {
		if _, err := svc.Login(ctx, "password", tc.user, "", tc.pw, "ip:10.1.0.20", false); !errors.Is(err, ErrDenied) {
			t.Fatalf("%s/%s: %v", tc.user, tc.pw, err)
		}
	}
	if _, err := svc.Login(ctx, "ldap", "alice", "", "x", "ip:10.1.0.10", false); !errors.Is(err, ErrMethod) {
		t.Fatalf("method: %v", err)
	}
	if _, err := svc.Login(ctx, "password", "alice", "", "x", "ip:::1", false); err == nil {
		t.Fatal("v6 client ip accepted")
	}
}

func TestThrottle(t *testing.T) {
	svc, now := newSvc(t)
	ctx := context.Background()
	for range failLimit {
		svc.Login(ctx, "password", "alice", "", "wrong", "ip:10.1.0.30", false)
	}
	// right password, same IP: throttled
	if _, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.30", false); !errors.Is(err, ErrThrottled) {
		t.Fatalf("ip throttle: %v", err)
	}
	// other IP, same user: throttled too (per-user counter)
	if _, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.31", false); !errors.Is(err, ErrThrottled) {
		t.Fatalf("user throttle: %v", err)
	}
	*now = now.Add(failWindow)
	if _, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.30", false); err != nil {
		t.Fatalf("after window: %v", err)
	}
}

func TestThrottlesListAndClear(t *testing.T) {
	svc, now := newSvc(t)
	ctx := context.Background()
	if got := svc.Throttles(); len(got) != 0 {
		t.Fatalf("fresh: %+v", got)
	}
	for range failLimit {
		svc.Login(ctx, "password", "alice", "", "wrong", "ip:10.1.0.30", false)
		*now = now.Add(time.Second)
	}
	svc.Login(ctx, "password", "bob", "", "wrong", "ip:10.1.0.31", false)
	got := svc.Throttles()
	want := []Throttle{
		{Key: "chn:ip:10.1.0.30", Failures: failLimit, Blocked: true},
		{Key: "chn:ip:10.1.0.31", Failures: 1},
		{Key: "user:alice", Failures: failLimit, Blocked: true},
		{Key: "user:bob", Failures: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("throttles: %+v", got)
	}
	for i := range want {
		if got[i].Key != want[i].Key || got[i].Failures != want[i].Failures || got[i].Blocked != want[i].Blocked {
			t.Fatalf("throttle %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	// blocked: let through when the oldest of the last failLimit failures leaves the window
	if first := now.Add(-time.Duration(failLimit) * time.Second); !got[0].Until.Equal(first.Add(failWindow)) {
		t.Fatalf("until: %v", got[0].Until)
	}
	// clearing a channel lifts that channel only: alice's own counter still blocks her
	if c := svc.ClearThrottles([]string{"chn:ip:10.1.0.30", "chn:ip:10.9.9.9"}); len(c) != 1 || c[0] != "chn:ip:10.1.0.30" {
		t.Fatalf("cleared: %v", c)
	}
	if _, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.30", false); !errors.Is(err, ErrThrottled) {
		t.Fatalf("user still throttled: %v", err)
	}
	svc.ClearThrottles([]string{"user:alice"})
	if _, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.30", false); err != nil {
		t.Fatalf("after clear: %v", err)
	}
	// expired failures are not listed
	*now = now.Add(failWindow)
	if got := svc.Throttles(); len(got) != 0 {
		t.Fatalf("after window: %+v", got)
	}
}

func TestRefreshRotation(t *testing.T) {
	svc, now := newSvc(t)
	start := *now
	r1, err := svc.Login(context.Background(), "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(9 * time.Minute)
	r2, err := svc.Refresh(r1.RefreshToken, "ip:10.1.0.10")
	if err != nil {
		t.Fatal(err)
	}
	if r2.RefreshToken == r1.RefreshToken || !r2.RefreshExpires.Equal(start.Add(DefaultRefreshTTL)) {
		t.Fatalf("rotation must keep the absolute expiry: %+v", r2)
	}
	if _, err := svc.Refresh(r1.RefreshToken, "ip:10.1.0.10"); !errors.Is(err, ErrDenied) {
		t.Fatalf("reuse of rotated token: %v", err)
	}
	// wrong channel burns the token
	if _, err := svc.Refresh(r2.RefreshToken, "ip:10.1.0.99"); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong ip: %v", err)
	}
	if _, err := svc.Refresh(r2.RefreshToken, "ip:10.1.0.10"); !errors.Is(err, ErrDenied) {
		t.Fatalf("burned token: %v", err)
	}
	// near the end of the session the access token is capped
	start = *now
	r3, _ := svc.Login(context.Background(), "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	*now = start.Add(DefaultRefreshTTL - time.Minute)
	r4, err := svc.Refresh(r3.RefreshToken, "ip:10.1.0.10")
	if err != nil || !r4.ExpiresAt.Equal(r4.RefreshExpires) {
		t.Fatalf("cap: %v %+v", err, r4)
	}
	*now = start.Add(DefaultRefreshTTL)
	if _, err := svc.Refresh(r4.RefreshToken, "ip:10.1.0.10"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired session: %v", err)
	}
}

func TestTokenBackendAndStore(t *testing.T) {
	svc, now := newSvc(t)
	tb, _ := svc.Backend("token")
	tok := NewToken()
	c, err := tb.(Enroller).Enroll(tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tb.(Enroller).Enroll("a passphrase somebody chose"); err == nil {
		t.Fatal("a chosen secret was enrolled as a token")
	}
	var stored map[string]string
	if json.Unmarshal(c, &stored) != nil || len(stored) != 1 || len(stored["sha384"]) != 96 || strings.Contains(string(c), tok) {
		t.Fatalf("stored token credential: %s", c)
	}
	svc.Store.SetCredential("bob", KindOrg, "token", c)
	if _, err := svc.Login(context.Background(), "token", "bob", "", tok, "ip:10.1.0.11", false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Login(context.Background(), "token", "alice", "", tok, "ip:10.1.0.11", false); !errors.Is(err, ErrDenied) {
		t.Fatalf("token of another user: %v", err)
	}
	r, _ := svc.Login(context.Background(), "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	raw, _ := os.ReadFile(svc.Store.path)
	if strings.Contains(string(raw), r.RefreshToken) || !strings.Contains(string(raw), refreshKey(r.RefreshToken)) || len(refreshKey(r.RefreshToken)) != 96 {
		t.Fatal("sessions are not keyed by the refresh token's SHA-384")
	}

	// persisted: reopen
	st2, err := OpenStore(svc.Store.path)
	if err != nil {
		t.Fatal(err)
	}
	u := st2.Users(*now, "")
	if len(u) != 2 || u[0].Name != "alice" || u[0].Sessions != 1 || u[1].Methods[0] != "token" {
		t.Fatalf("users: %+v", u)
	}
	if n, _ := st2.Revoke("alice"); n != 1 {
		t.Fatalf("revoke: %d", n)
	}
	if _, ok, _ := st2.TakeSession(r.RefreshToken, *now); ok {
		t.Fatal("revoked session still usable")
	}
	if ok, _ := st2.DeleteUser("bob"); !ok {
		t.Fatal("delete")
	}
	if _, ok := st2.Credential("bob", "token"); ok {
		t.Fatal("credential survived delete")
	}
}

func TestConsoleTokens(t *testing.T) {
	svc, nowp := newSvc(t)
	now := *nowp
	ctx := context.Background()
	if _, err := svc.ConsoleLogin(ctx, "password", "alice", "", "wrong", "ptctl"); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong password: %v", err)
	}
	res, err := svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	if err != nil {
		t.Fatal(err)
	}
	ks := ParseJWKS([]JWK{svc.Signer.JWK()})
	c, err := VerifyConsole(res.Token, ks, now)
	if err != nil || c.Sub != "alice" || c.Aud != AudConsole || res.ExpiresIn != int64(DefaultConsoleTTL/time.Second) {
		t.Fatalf("console token: %+v %v", c, err)
	}
	// not an access token, and an access token is not a console token
	if _, err := Verify(res.Token, ks, now); err == nil {
		t.Error("a console token verified as an access token")
	}
	at, err := svc.Login(ctx, "password", "alice", "", "correct horse", "wg:"+strings.Repeat("A", 43)+"=", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyConsole(at.AccessToken, ks, now); err == nil {
		t.Error("an access token verified as a console token")
	}
	if _, err := VerifyConsole(res.Token, ks, now.Add(DefaultConsoleTTL)); !errors.Is(err, ErrExpired) {
		t.Errorf("expiry: %v", err)
	}
	// exchange: an identity token of the native IdP
	id, err := svc.IdPLogin(ctx, "password", "alice", "", "correct horse", "cli")
	if err != nil {
		t.Fatal(err)
	}
	ex, err := svc.ConsoleExchange(ctx, id.IDToken, TokenTypeNativeID, "ptctl")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := VerifyConsole(ex.Token, ks, now); err != nil || c.Sub != "alice" || ex.ExpiresIn > int64(DefaultIDTTL/time.Second) {
		t.Errorf("exchanged: %+v %v", c, err)
	}
	if _, err := svc.ConsoleExchange(ctx, res.Token, TokenTypeNativeID, "ptctl"); err == nil {
		t.Error("a console token exchanged as an identity token")
	}
	if ex.RefreshToken != "" {
		t.Error("an exchanged console token opened a session")
	}
}

func TestConsoleSessions(t *testing.T) {
	svc, nowp := newSvc(t)
	start := *nowp
	ctx := context.Background()
	ks := ParseJWKS([]JWK{svc.Signer.JWK()})
	res, err := svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	if err != nil || res.RefreshToken == "" || res.RefreshExpiresIn != int64(DefaultConsoleSessionTTL/time.Second) {
		t.Fatalf("login: %+v %v", res, err)
	}
	// a console refresh token is no gateway's or client's
	if _, err := svc.Refresh(res.RefreshToken, "ip:10.1.0.10"); !errors.Is(err, ErrDenied) {
		t.Errorf("gateway refresh with a console token: %v", err)
	}
	res, err = svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IdPRefresh(res.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("IdP refresh with a console token: %v", err)
	}
	res, _ = svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	// and a portal session's token is not the console's, nor spent by trying
	pr, err := svc.Login(ctx, "password", "alice", "", "correct horse", "ip:10.1.0.10", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsoleRefresh(pr.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("console refresh with a portal token: %v", err)
	}
	if err := svc.ConsoleLogout(pr.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Refresh(pr.RefreshToken, "ip:10.1.0.10"); err != nil {
		t.Errorf("portal session spent by the console: %v", err)
	}
	// rotation; the old token is spent
	*nowp = start.Add(10 * time.Minute)
	r2, err := svc.ConsoleRefresh(res.RefreshToken)
	if err != nil || r2.RefreshToken == res.RefreshToken || r2.ExpiresIn != int64(DefaultConsoleTTL/time.Second) {
		t.Fatalf("refresh: %+v %v", r2, err)
	}
	if c, err := VerifyConsole(r2.Token, ks, *nowp); err != nil || c.Sub != "alice" {
		t.Errorf("refreshed token: %+v %v", c, err)
	}
	if _, err := svc.ConsoleRefresh(res.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("reused refresh token: %v", err)
	}
	// near the session's end the token is cut to it; after it, nothing
	*nowp = start.Add(DefaultConsoleSessionTTL - time.Minute)
	r3, err := svc.ConsoleRefresh(r2.RefreshToken)
	if err != nil || r3.ExpiresIn != 60 || r3.RefreshExpiresIn != 60 {
		t.Fatalf("refresh near the end: %+v %v", r3, err)
	}
	*nowp = start.Add(DefaultConsoleSessionTTL)
	if _, err := svc.ConsoleRefresh(r3.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("refresh after the session's end: %v", err)
	}
	// logout and revoke end a session
	*nowp = start
	a, _ := svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	b, _ := svc.ConsoleLogin(ctx, "password", "alice", "", "correct horse", "ptctl")
	if err := svc.ConsoleLogout(a.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsoleRefresh(a.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("refresh after logout: %v", err)
	}
	if _, err := svc.Store.Revoke("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ConsoleRefresh(b.RefreshToken); !errors.Is(err, ErrDenied) {
		t.Errorf("refresh after revoke: %v", err)
	}
}

// Names of nobody are throttled by what was typed, each on its own: no
// shared bucket for UnknownLogin, and another user's account is not touched.
func TestThrottleUnknownByTyped(t *testing.T) {
	svc, _ := newSvc(t)
	ctx := context.Background()
	for range failLimit {
		svc.IdPLogin(ctx, "password", UnknownLogin, "u-of-another-org", "wrong", "src-a")
	}
	if _, err := svc.IdPLogin(ctx, "password", UnknownLogin, "u-of-another-org", "x", "src-b"); !errors.Is(err, ErrThrottled) {
		t.Errorf("the typed name is throttled: %v", err)
	}
	if _, err := svc.IdPLogin(ctx, "password", UnknownLogin, "someone-else", "x", "src-b"); !errors.Is(err, ErrDenied) {
		t.Errorf("another unknown name is not: %v", err)
	}
	if _, err := svc.IdPLogin(ctx, "password", "alice", "alice", "correct horse", "src-b"); err != nil {
		t.Errorf("a real user is not: %v", err)
	}
}

// slowBackend: a wrong password every time, after a delay (a KDF's worth).
type slowBackend struct {
	delay     time.Duration
	calls     atomic.Int64
	now, peak atomic.Int64
}

func (b *slowBackend) Method() string { return "slow" }
func (b *slowBackend) Authenticate(ctx context.Context, user, secret string) (bool, error) {
	b.calls.Add(1)
	n := b.now.Add(1)
	for p := b.peak.Load(); n > p && !b.peak.CompareAndSwap(p, n); p = b.peak.Load() {
	}
	time.Sleep(b.delay)
	b.now.Add(-1)
	return false, nil
}

func newSlowSvc(t *testing.T) (*Service, *slowBackend) {
	t.Helper()
	st, err := OpenStore(filepath.Join(t.TempDir(), "store.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	b := &slowBackend{delay: 50 * time.Millisecond}
	return NewService(st, NewSigner(k), b), b
}

// Tries sent at once are limited like tries sent one by one: the check and
// the record no longer have a secret check between them, so 200 parallel
// tries reach the backend failLimit times (before: all 200).
func TestThrottleHoldsUnderParallelTries(t *testing.T) {
	ctx := context.Background()
	for name, try := range map[string]func(s *Service) error{
		"portal": func(s *Service) error {
			_, err := s.Login(ctx, "slow", "alice", "", "x", "ip:10.1.0.30", false)
			return err
		},
		"idp": func(s *Service) error {
			_, err := s.IdPLogin(ctx, "slow", "alice", "", "x", "ip:10.1.0.30")
			return err
		},
		"console": func(s *Service) error {
			_, err := s.ConsoleLogin(ctx, "slow", "alice", "", "x", "10.0.0.9")
			return err
		},
	} {
		svc, b := newSlowSvc(t)
		var wg sync.WaitGroup
		var throttled, denied atomic.Int64
		for range 200 {
			wg.Go(func() {
				switch err := try(svc); {
				case errors.Is(err, ErrThrottled):
					throttled.Add(1)
				case errors.Is(err, ErrDenied):
					denied.Add(1)
				default:
					t.Errorf("%s: %v", name, err)
				}
			})
		}
		wg.Wait()
		if c := b.calls.Load(); c != failLimit || denied.Load() != failLimit || throttled.Load() != 200-failLimit {
			t.Errorf("%s: %d checks, %d denied, %d throttled; want %d/%d/%d", name, c, denied.Load(), throttled.Load(),
				failLimit, failLimit, 200-failLimit)
		}
		// the reservations are gone; the failures stay
		if len(svc.inflight) != 0 {
			t.Errorf("%s: in flight left: %v", name, svc.inflight)
		}
		if err := try(svc); !errors.Is(err, ErrThrottled) {
			t.Errorf("%s: after: %v", name, err)
		}
	}
}

// Secret checks run at most one per CPU at once, whoever asks.
func TestVerificationsBounded(t *testing.T) {
	svc, b := newSlowSvc(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			svc.Login(ctx, "slow", "unknown", fmt.Sprintf("u%d", i), "x", fmt.Sprintf("ip:10.1.%d.%d", i/250, i%250+1), false)
		})
	}
	wg.Wait()
	if p, c := b.peak.Load(), int64(cap(svc.verify)); p > c || b.calls.Load() != 64 {
		t.Errorf("peak %d checks at once (limit %d), %d checks", p, c, b.calls.Load())
	}
	// a caller that gives up while waiting for a slot gets its error, and
	// its reservation is released
	for range cap(svc.verify) {
		svc.verify <- struct{}{}
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Millisecond)
	defer cancel()
	if _, err := svc.Login(cctx, "slow", "unknown", "late", "x", "ip:10.9.0.1", false); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting caller: %v", err)
	}
	if len(svc.inflight) != 0 {
		t.Errorf("in flight left: %v", svc.inflight)
	}
}
