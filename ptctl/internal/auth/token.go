// Package auth is ptauth's core: pluggable credential backends, a credential
// and session store, and short-lived signed access tokens.
//
// ptauth only proves *who* someone is. What they may do (groups, rules) stays
// in the policy owned by ptctl, so tokens carry no groups.
package auth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const Issuer = "ptauth"

// Token types (JWS header "typ"). An access token is what gateways honour
// (bound to a channel); an identity token is what a client holds to prove who
// it is, from ptauth's own IdP (later: an external IdP's id_token instead).
const (
	TypAccess = "at+jwt"        // RFC 9068
	TypID     = "portti-id+jwt" // ptauth native identity token
	// Audience of native identity tokens: only ptauth's token exchange takes them.
	AudExchange = "ptauth-exchange"
)

var b64 = base64.RawURLEncoding

// Claims of a token (a compact JWS, alg EdDSA). An access token is bound to
// the channel it was issued for (RFC 7800 confirmation, member "chn"): a
// gateway honours it only for traffic arriving over that channel. An identity
// token has no channel but an audience (AudExchange).
type Claims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud string   `json:"aud,omitempty"`
	Cnf *Cnf     `json:"cnf,omitempty"`
	Amr []string `json:"amr"`           // authentication methods, e.g. ["password"]
	Acr string   `json:"acr,omitempty"` // assurance: "user" (a person authenticated)
	Iat int64    `json:"iat"`
	Exp int64    `json:"exp"`
	Jti string   `json:"jti"`
}

// Channel is the access token's binding ("" if none).
func (c *Claims) Channel() string {
	if c.Cnf == nil {
		return ""
	}
	return c.Cnf.Chn
}

// Cnf is the token's proof-of-possession binding.
type Cnf struct {
	Chn string `json:"chn"` // see ParseChannel
}

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Signer issues access tokens with one Ed25519 key.
type Signer struct {
	key ed25519.PrivateKey
	Kid string
}

func NewSigner(key ed25519.PrivateKey) *Signer {
	return &Signer{key: key, Kid: KeyID(key.Public().(ed25519.PublicKey))}
}

// KeyID = first 8 bytes of SHA-256(public key), hex.
func KeyID(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

func (s *Signer) Public() ed25519.PublicKey { return s.key.Public().(ed25519.PublicKey) }

// Sign issues an access token.
func (s *Signer) Sign(c Claims) (string, error) { return s.SignAs(TypAccess, c) }

func (s *Signer) SignAs(typ string, c Claims) (string, error) {
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: typ, Kid: s.Kid})
	if err != nil {
		return "", err
	}
	p, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(p)
	return input + "." + b64.EncodeToString(ed25519.Sign(s.key, []byte(input))), nil
}

var (
	ErrMalformed = errors.New("token: malformed")
	ErrSignature = errors.New("token: bad signature")
	ErrExpired   = errors.New("token: expired")
)

// Verify checks an access token: signature, type, issuer, expiry and that it
// is bound to a channel. It is what any other component (ptproxy, ptctl) does
// with the published keys.
func Verify(tok string, keys map[string]ed25519.PublicKey, now time.Time) (*Claims, error) {
	c, err := VerifyAs(TypAccess, tok, keys, now)
	if err == nil && c.Channel() == "" {
		return nil, ErrMalformed
	}
	return c, err
}

// VerifyAs checks a token of the given type.
func VerifyAs(typ, tok string, keys map[string]ed25519.PublicKey, now time.Time) (*Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil, ErrMalformed
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, ErrMalformed
	}
	var h header
	if json.Unmarshal(hb, &h) != nil || h.Alg != "EdDSA" {
		return nil, ErrMalformed
	}
	if h.Typ != typ {
		return nil, fmt.Errorf("token: type %q, want %q", h.Typ, typ)
	}
	pub, ok := keys[h.Kid]
	if !ok {
		return nil, fmt.Errorf("token: unknown kid %q", h.Kid)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrSignature
	}
	pb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, ErrMalformed
	}
	var c Claims
	if json.Unmarshal(pb, &c) != nil || c.Sub == "" {
		return nil, ErrMalformed
	}
	if c.Iss != Issuer {
		return nil, fmt.Errorf("token: issuer %q", c.Iss)
	}
	if now.Unix() >= c.Exp {
		return nil, ErrExpired
	}
	return &c, nil
}

// JWK is the public key as published on /v1/keys (RFC 8037 OKP).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

func (s *Signer) JWK() JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", Alg: "EdDSA", Use: "sig", Kid: s.Kid, X: b64.EncodeToString(s.Public())}
}
