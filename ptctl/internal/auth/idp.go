package auth

// ptauth as an identity provider for clients, and as a token exchange
// (RFC 8693-shaped) in front of the gateways.
//
//	client ──(password / IdP refresh)──► IdP: identity token (who, no channel)
//	client ──identity token──► gateway ──exchange(token, channel)──► access token bound to channel
//
// The native IdP is one source of identity tokens. An external IdP (OIDC
// id_token, a SAML assertion turned into one) plugs in as another
// SubjectVerifier; nothing downstream of Exchange changes.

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
	// TokenTypeNativeID is the subject_token_type of ptauth's own identity tokens.
	TokenTypeNativeID = "urn:portti:params:oauth:token-type:id_token"

	DefaultIDTTL         = 15 * time.Minute
	DefaultIdPSessionTTL = 7 * 24 * time.Hour
)

var ErrTokenType = errors.New("unsupported subject_token_type")

// Subject is what a verified subject token says.
type Subject struct {
	UserID  string
	Amr     []string
	Issuer  string
	Expires time.Time
}

// SubjectVerifier validates subject tokens of one type (one IdP).
type SubjectVerifier interface {
	TokenType() string
	VerifySubject(ctx context.Context, token string, now time.Time) (Subject, error)
}

// NativeIDVerifier accepts identity tokens issued by this ptauth.
type NativeIDVerifier struct{ Signer *Signer }

func (NativeIDVerifier) TokenType() string { return TokenTypeNativeID }

func (v NativeIDVerifier) VerifySubject(_ context.Context, tok string, now time.Time) (Subject, error) {
	keys := map[string]ed25519.PublicKey{v.Signer.Kid: v.Signer.Public()}
	c, err := VerifyAs(TypID, tok, keys, now)
	if err != nil {
		return Subject{}, err
	}
	if c.Aud != AudExchange {
		return Subject{}, fmt.Errorf("token: audience %q", c.Aud)
	}
	return Subject{UserID: c.Sub, Amr: c.Amr, Issuer: c.Iss, Expires: time.Unix(c.Exp, 0)}, nil
}

// IdPResult is what a client gets from the native IdP.
type IdPResult struct {
	User             string `json:"user"`
	IDToken          string `json:"id_token"`
	TokenType        string `json:"token_type"` // subject_token_type to use for exchange
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
}

// RegisterSubject adds (or replaces) the verifier for a subject token type.
func (s *Service) RegisterSubject(v SubjectVerifier) {
	s.subjects[v.TokenType()] = v
}

// IdPLogin authenticates a person for a client (no channel involved: the
// identity token says who, a gateway later says where). source is what the
// gateway knows about the requester, used only to throttle.
func (s *Service) IdPLogin(ctx context.Context, method, user, typed, secret, source string) (*IdPResult, error) {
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
	return s.issueIdP(user, []string{method}, now, now, now.Add(s.IdPSessionTTL))
}

// IdPRefresh rotates a client's IdP refresh token (absolute lifetime kept).
// Only IdP sessions (no channel) qualify; a portal's channel-bound refresh
// token is refused here and vice versa.
func (s *Service) IdPRefresh(refresh string) (*IdPResult, error) {
	now := s.Now()
	sess, ok, err := s.Store.TakeSession(refresh, now)
	if err != nil {
		return nil, err
	}
	if !ok || sess.Channel != "" {
		return nil, ErrDenied
	}
	return s.issueIdP(sess.User, sess.Amr, now, sess.Created, sess.Expires)
}

func (s *Service) issueIdP(user string, amr []string, now, created, rexp time.Time) (*IdPResult, error) {
	exp := now.Add(s.IDTTL)
	if rexp.Before(exp) {
		exp = rexp
	}
	tok, err := s.Signer.SignAs(TypID, Claims{Iss: Issuer, Sub: user, Aud: AudExchange, Amr: amr, Acr: "user",
		Iat: now.Unix(), Exp: exp.Unix(), Jti: newJTI()})
	if err != nil {
		return nil, err
	}
	raw := make([]byte, 32)
	rand.Read(raw)
	rt := hex.EncodeToString(raw)
	if err := s.Store.AddSession(rt, Session{User: user, Channel: "", Amr: amr, Created: created.UTC(), Expires: rexp.UTC()}, now); err != nil {
		return nil, err
	}
	return &IdPResult{User: user, IDToken: tok, TokenType: TokenTypeNativeID, ExpiresIn: exp.Unix() - now.Unix(),
		RefreshToken: rt, RefreshExpiresIn: rexp.Unix() - now.Unix()}, nil
}

// Exchange turns a subject token (from any registered IdP) into an access
// token bound to channel. The access token never outlives the subject token,
// so a client keeps proving itself by re-exchanging a fresh one.
func (s *Service) Exchange(ctx context.Context, subjectToken, subjectType, channel string) (*Result, error) {
	ch, err := ParseChannel(channel)
	if err != nil {
		return nil, err
	}
	v, ok := s.subjects[subjectType]
	if !ok {
		return nil, ErrTokenType
	}
	now := s.Now()
	if s.throttled(now, "chn:"+ch) {
		return nil, ErrThrottled
	}
	sub, err := v.VerifySubject(ctx, subjectToken, now)
	if err != nil {
		s.fail(now, "chn:"+ch)
		return nil, fmt.Errorf("%w: %v", ErrDenied, err)
	}
	exp := now.Add(s.AccessTTL)
	if sub.Expires.Before(exp) {
		exp = sub.Expires
	}
	at, err := s.Signer.Sign(Claims{Iss: Issuer, Sub: sub.UserID, Cnf: &Cnf{Chn: ch}, Amr: sub.Amr, Acr: "user",
		Iat: now.Unix(), Exp: exp.Unix(), Jti: newJTI()})
	if err != nil {
		return nil, err
	}
	return &Result{User: sub.UserID, AccessToken: at, ExpiresAt: time.Unix(exp.Unix(), 0).UTC(), ExpiresIn: exp.Unix() - now.Unix()}, nil
}

func newJTI() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}
