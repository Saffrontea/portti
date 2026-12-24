// Package ptq is a client of ptquery, the log platform's query service
// (docs/log-platform.md).
package ptq

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"portti/ptctl/internal/httpx"
)

type Client struct {
	base, token string
	hc          *http.Client
}

// RootPool trusts only one root (ptctl's: ptquery's certificate is issued
// under it).
func RootPool(root *x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(root)
	return p
}

// RootFile reads a PEM root into a pool of its own.
func RootFile(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return p, nil
}

func New(base, token string, roots *x509.CertPool) *Client {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	return &Client{base: strings.TrimRight(base, "/"), token: token, hc: &http.Client{Timeout: 30 * time.Second, Transport: httpx.Transport(tr)}}
}

type Request struct {
	SQL    string `json:"sql"`
	Params []any  `json:"params,omitempty"`
	FromMS *int64 `json:"from_ms,omitempty"`
	ToMS   *int64 `json:"to_ms,omitempty"`
	Org    string `json:"org,omitempty"`
}

type Result struct {
	Labels    []string          `json:"labels,omitempty"`
	Rows      []json.RawMessage `json:"rows"`
	Truncated bool              `json:"truncated"`
}

// QueryError is ptquery's refusal of a query (the query's fault, not ptquery's).
type QueryError struct{ Msg string }

func (e *QueryError) Error() string { return e.Msg }

func (z *Client) Query(q Request) (*Result, error) {
	b, err := json.Marshal(q)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", z.base+"/v1/query", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+z.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := z.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ptquery: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("ptquery: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		if resp.StatusCode == http.StatusBadRequest {
			return nil, &QueryError{e.Error}
		}
		return nil, fmt.Errorf("ptquery: %s: %s", resp.Status, e.Error)
	}
	var r Result
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("ptquery: %w", err)
	}
	return &r, nil
}
