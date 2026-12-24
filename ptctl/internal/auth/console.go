package auth

// Console tokens: what a person uses on ptctl's admin API (org admins). They
// say who (sub), for ptctl only (aud), and are not bound to a channel: the
// admin API is not reached over the gateway. A password login also opens a
// console session: a rotating refresh token (stored like the portal's
// sessions, under ConsoleChannel, so no gateway can refresh with it) that
// brings fresh console tokens until the session's absolute end, so the
// console need not ask for the password every ConsoleTTL. Revoking a user's
// sessions ends it. A type of their own, so no
// gateway ever takes one for an access token (and ptctl no access token).
// Whether the person may administer anything is ptctl's call (the policy's
// org admins), not ptauth's.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	// GrantTokenExchange is RFC 8693's grant type.
	GrantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange"

	TypConsole = "portti-console+jwt"
	AudConsole = "ptctl"
	// DefaultConsoleTTL is short: the console refreshes it from its session.
	DefaultConsoleTTL = 15 * time.Minute
	// DefaultConsoleSessionTTL: from the password login, never extended.
	DefaultConsoleSessionTTL = 8 * time.Hour
	// ConsoleChannel marks console sessions in the store. Not a gateway
	// channel (ParseChannel rejects it) and not the native IdP's (""), so
	// neither Refresh nor IdPRefresh accepts a console refresh token.
	ConsoleChannel = "console:ptctl"
)

// ConsoleResult is what ptctl gets back for a person logging in.
type ConsoleResult struct {
	User      string `json:"user"` // the user id
	Token     string `json:"access_token"`
	TokenType string `json:"token_type"` // "Bearer"
	ExpiresIn int64  `json:"expires_in"`
	// The console session (password logins only).
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresIn int64  `json:"refresh_expires_in,omitempty"`
}

// ConsoleLogin authenticates a person with a credential backend and issues
// a console token. source is what ptctl knows about the requester (throttling).
func (s *Service) ConsoleLogin(ctx context.Context, method, user, typed, secret, source string) (*ConsoleResult, error) {
	b, ok := s.backends[method]
	if !ok {
		return nil, ErrMethod
	}
	now := s.Now()
	keys := []string{"src:" + source, userKey(user, typed)}
	// the try is reserved before the secret is checked (in-flight tries count)
	if !s.reserve(now, keys...) {
		return nil, ErrThrottled
	}
	var failed []string
	defer func() { s.settle(now, keys, failed) }()
	if !ValidName(user) {
		failed = keys[:1] // the src: key only
		return nil, ErrDenied
	}
	ok, err := s.authenticate(ctx, b, user, secret)
	if err != nil {
		return nil, fmt.Errorf("%s backend: %w", method, err)
	}
	if !ok {
		failed = keys
		return nil, ErrDenied
	}
	res, err := s.issueConsole(user, []string{method}, now, now.Add(s.ConsoleTTL))
	if err != nil {
		return nil, err
	}
	return res, s.openConsoleSession(res, Session{User: user, Amr: []string{method}, Created: now, Expires: now.Add(s.ConsoleSessionTTL)}, now)
}

// ConsoleRefresh rotates a console refresh token into a new console token.
// The token is spent; the session's end stays fixed.
func (s *Service) ConsoleRefresh(refresh string) (*ConsoleResult, error) {
	now := s.Now()
	sess, ok, err := s.Store.TakeSessionOn(refresh, ConsoleChannel, now)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrDenied
	}
	exp := now.Add(s.ConsoleTTL)
	if sess.Expires.Before(exp) {
		exp = sess.Expires
	}
	res, err := s.issueConsole(sess.User, sess.Amr, now, exp)
	if err != nil {
		return nil, err
	}
	return res, s.openConsoleSession(res, sess, now)
}

// ConsoleLogout ends a console session. Other kinds of refresh token are
// left alone.
func (s *Service) ConsoleLogout(refresh string) error {
	_, _, err := s.Store.TakeSessionOn(refresh, ConsoleChannel, s.Now())
	return err
}

func (s *Service) openConsoleSession(res *ConsoleResult, sess Session, now time.Time) error {
	raw := make([]byte, 32)
	rand.Read(raw)
	rt := hex.EncodeToString(raw)
	sess.Channel = ConsoleChannel
	sess.Created, sess.Expires = sess.Created.UTC(), sess.Expires.UTC()
	if err := s.Store.AddSession(rt, sess, now); err != nil {
		return err
	}
	res.RefreshToken, res.RefreshExpiresIn = rt, sess.Expires.Unix()-now.Unix()
	return nil
}

// ConsoleExchange turns a subject token (any registered IdP) into a console
// token, which never outlives it.
func (s *Service) ConsoleExchange(ctx context.Context, subjectToken, subjectType, source string) (*ConsoleResult, error) {
	v, ok := s.subjects[subjectType]
	if !ok {
		return nil, ErrTokenType
	}
	now := s.Now()
	if s.throttled(now, "src:"+source) {
		return nil, ErrThrottled
	}
	sub, err := v.VerifySubject(ctx, subjectToken, now)
	if err != nil {
		s.fail(now, "src:"+source)
		return nil, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	exp := now.Add(s.ConsoleTTL)
	if sub.Expires.Before(exp) {
		exp = sub.Expires
	}
	return s.issueConsole(sub.UserID, sub.Amr, now, exp)
}

func (s *Service) issueConsole(user string, amr []string, now, exp time.Time) (*ConsoleResult, error) {
	tok, err := s.Signer.SignAs(TypConsole, Claims{Iss: Issuer, Sub: user, Aud: AudConsole, Amr: amr, Acr: "user",
		Iat: now.Unix(), Exp: exp.Unix(), Jti: newJTI()})
	if err != nil {
		return nil, err
	}
	return &ConsoleResult{User: user, Token: tok, TokenType: "Bearer", ExpiresIn: exp.Unix() - now.Unix()}, nil
}

// VerifyConsole checks a console token (what ptctl does with ptauth's keys).
func VerifyConsole(tok string, keys map[string]ed25519.PublicKey, now time.Time) (*Claims, error) {
	c, err := VerifyAs(TypConsole, tok, keys, now)
	if err != nil {
		return nil, err
	}
	if c.Aud != AudConsole || c.Cnf != nil {
		return nil, errors.New("token: not a console token")
	}
	return c, nil
}

// ParseJWKS reads /v1/keys (RFC 8037 OKP Ed25519 keys) into kid -> key.
func ParseJWKS(keys []JWK) map[string]ed25519.PublicKey {
	m := map[string]ed25519.PublicKey{}
	for _, k := range keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		x, err := b64.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		m[k.Kid] = ed25519.PublicKey(x)
	}
	return m
}
