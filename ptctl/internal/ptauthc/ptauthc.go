// Package ptauthc is a client of ptauth's API (an API token of one role) and
// a verifier of its console tokens.
package ptauthc

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"portti/ptctl/internal/auth"
	"portti/ptctl/internal/httpx"
)

type Client struct {
	base, token string
	hc          *http.Client

	mu      sync.Mutex
	keys    map[string]ed25519.PublicKey
	fetched time.Time
}

func New(base, token string) *Client {
	return &Client{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 10 * time.Second, Transport: httpx.Transport(nil)}}
}

// Do calls ptauth: status, body (at most 1 MiB).
func (z *Client) Do(method, path string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, z.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+z.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := z.hc.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

// keySet: ptauth's public keys (GET /v1/keys), cached; refresh refetches
// them (a rotated key), at most once a minute.
func (z *Client) keySet(refresh bool) map[string]ed25519.PublicKey {
	z.mu.Lock()
	defer z.mu.Unlock()
	if (z.keys == nil || refresh) && time.Since(z.fetched) > time.Minute {
		z.fetched = time.Now()
		var set struct {
			Keys []auth.JWK `json:"keys"`
		}
		if st, b, err := z.Do("GET", "/v1/keys", nil); err == nil && st == 200 && json.Unmarshal(b, &set) == nil {
			z.keys = auth.ParseJWKS(set.Keys)
		} else {
			log.Printf("ptauth keys: status %d err %v", st, err)
		}
	}
	return z.keys
}

// VerifyConsole checks a console token's signature and expiry: its
// subject (a user id).
func (z *Client) VerifyConsole(tok string) (string, error) {
	c, err := auth.VerifyConsole(tok, z.keySet(false), time.Now())
	if err != nil {
		if c, err = auth.VerifyConsole(tok, z.keySet(true), time.Now()); err != nil {
			return "", err
		}
	}
	return c.Sub, nil
}
