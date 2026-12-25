package auth

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Backend verifies one kind of secret. The rest of ptauth (sessions, tokens,
// the HTTP API) never looks at secrets itself, so password is just one
// backend among others; an external one (LDAP, OIDC) implements only this.
type Backend interface {
	Method() string
	Authenticate(ctx context.Context, user, secret string) (bool, error)
}

// Enroller is a Backend whose credentials ptauth stores itself.
type Enroller interface {
	Backend
	// Enroll turns a secret into what is stored for the user.
	Enroll(secret string) (json.RawMessage, error)
}

// ---- password: PBKDF2-HMAC-SHA256 (stdlib only) ----

const (
	PasswordIter   = 600_000 // OWASP 2023 guidance for PBKDF2-SHA256
	minPasswordLen = 8
	maxPasswordLen = 1024
)

type passwordHash struct {
	Alg  string `json:"alg"` // "pbkdf2-sha256"
	Iter int    `json:"iter"`
	Salt string `json:"salt"` // hex
	Hash string `json:"hash"` // hex, 32 bytes
}

type Password struct {
	Store *Store
	Iter  int // 0 = PasswordIter (tests lower it)
	dummy passwordHash
}

func NewPassword(st *Store, iter int) *Password {
	if iter <= 0 {
		iter = PasswordIter
	}
	p := &Password{Store: st, Iter: iter}
	// Unknown users are checked against this, so timing does not reveal
	// which names exist.
	raw, _ := p.Enroll("ptauth-dummy-password")
	json.Unmarshal(raw, &p.dummy)
	return p
}

func (*Password) Method() string { return "password" }

func (p *Password) Enroll(secret string) (json.RawMessage, error) {
	if len(secret) < minPasswordLen || len(secret) > maxPasswordLen {
		return nil, fmt.Errorf("password must be %d-%d bytes", minPasswordLen, maxPasswordLen)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	h, err := pbkdf2.Key(sha256.New, secret, salt, p.Iter, 32)
	if err != nil {
		return nil, err
	}
	return json.Marshal(passwordHash{Alg: "pbkdf2-sha256", Iter: p.Iter, Salt: hex.EncodeToString(salt), Hash: hex.EncodeToString(h)})
}

func (p *Password) Authenticate(_ context.Context, user, secret string) (bool, error) {
	stored := p.dummy
	found := false
	if raw, ok := p.Store.Credential(user, p.Method()); ok {
		if err := json.Unmarshal(raw, &stored); err != nil {
			return false, fmt.Errorf("password for %q: %w", user, err)
		}
		found = true
	}
	if stored.Alg != "pbkdf2-sha256" || stored.Iter <= 0 {
		return false, errors.New("password: unsupported stored hash")
	}
	salt, err1 := hex.DecodeString(stored.Salt)
	want, err2 := hex.DecodeString(stored.Hash)
	if err1 != nil || err2 != nil || len(secret) > maxPasswordLen {
		return false, nil
	}
	got, err := pbkdf2.Key(sha256.New, secret, salt, stored.Iter, len(want))
	if err != nil {
		return false, err
	}
	return found && subtle.ConstantTimeCompare(got, want) == 1, nil
}

// ---- token: long random API token, stored as SHA-384 (for 407 / CLI) ----

type Token struct{ Store *Store }

type tokenHash struct {
	SHA384 string `json:"sha384"`
}

func (*Token) Method() string { return "token" }

const tokenBytes = 24 // random bytes in a token (hex on the wire)

// NewToken returns a fresh random token for enrollment.
func NewToken() string {
	b := make([]byte, tokenBytes)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// Enroll takes only what NewToken makes: a fast hash is enough for 192
// random bits, not for a secret somebody chose.
func (*Token) Enroll(secret string) (json.RawMessage, error) {
	if b, err := hex.DecodeString(secret); err != nil || len(b) != tokenBytes {
		return nil, errors.New("not a generated token")
	}
	s := sha512.Sum384([]byte(secret))
	return json.Marshal(tokenHash{SHA384: hex.EncodeToString(s[:])})
}

func (t *Token) Authenticate(_ context.Context, user, secret string) (bool, error) {
	got := sha512.Sum384([]byte(secret))
	raw, ok := t.Store.Credential(user, t.Method())
	var th tokenHash
	if ok {
		if err := json.Unmarshal(raw, &th); err != nil {
			return false, err
		}
	}
	want, err := hex.DecodeString(th.SHA384)
	if err != nil || len(want) != len(got) {
		want = make([]byte, len(got)) // compare anyway; never matches a real digest
		ok = false
	}
	return ok && subtle.ConstantTimeCompare(got[:], want) == 1, nil
}
