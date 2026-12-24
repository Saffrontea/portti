package main

// portti CA: a root kept only in ptcp, and short-lived intermediates issued to
// gateways from CSRs (the gateway's key never leaves the gateway).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"portti/ptctl/internal/httpx"
	"sort"
	"strings"
	"time"
)

const (
	rootLifetime         = 10 * 365 * 24 * time.Hour
	intermediateLifetime = 30 * 24 * time.Hour
)

type authority struct {
	dir     string
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
}

func randSerial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(err)
	}
	return n
}

func loadOrCreateCA(dir string) (*authority, error) {
	if err := os.MkdirAll(filepath.Join(dir, "issued"), 0o700); err != nil {
		return nil, err
	}
	keyPath, certPath := filepath.Join(dir, "root.key"), filepath.Join(dir, "root.pem")
	keyPEM, kerr := os.ReadFile(keyPath)
	certPEM, cerr := os.ReadFile(certPath)
	if kerr == nil && cerr == nil {
		return parseCA(dir, certPEM, keyPEM)
	}
	if !errors.Is(kerr, os.ErrNotExist) || !errors.Is(cerr, os.ErrNotExist) {
		return nil, fmt.Errorf("ca: need both or neither of %s and %s", keyPath, certPath)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "portti Root CA", Organization: []string{"portti"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(rootLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileMode(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeFileMode(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	log.Printf("ca: created new root CA in %s", dir)
	return parseCA(dir, certPEM, keyPEM)
}

func parseCA(dir string, certPEM, keyPEM []byte) (*authority, error) {
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, errors.New("ca: bad PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok || !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("ca: root key does not match root certificate")
	}
	return &authority{dir: dir, cert: cert, certPEM: certPEM, key: key}, nil
}

// signIntermediate issues a gateway CA for agentID from a PEM CSR.
// Only the CSR's public key is used; subject and constraints are ours.
func (a *authority) signIntermediate(csrPEM []byte, agentID string) ([]byte, *x509.Certificate, error) {
	b, _ := pem.Decode(csrPEM)
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, nil, errors.New("expected a PEM CERTIFICATE REQUEST")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("csr signature: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || (pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384()) {
		return nil, nil, errors.New("csr key must be ECDSA P-256 or P-384")
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(),
		Subject:               pkix.Name{CommonName: "portti Gateway CA " + agentID, Organization: []string{"portti"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(intermediateLifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, pub, a.key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	name := fmt.Sprintf("%s-%x.pem", agentID, cert.SerialNumber)
	if err := writeFileMode(filepath.Join(a.dir, "issued", name), out, 0o644); err != nil {
		return nil, nil, err
	}
	return out, cert, nil
}

func writeFileMode(path string, b []byte, mode os.FileMode) error {
	return httpx.WriteAtomic(path, b, mode)
}

// ---- handlers ----

func (s *server) getRootCA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(s.ca.certPEM)
}

func (s *server) postIntermediate(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get("X-Portti-Agent")
	if !agentIDRe.MatchString(id) {
		httpx.Error(w, http.StatusBadRequest, "X-Portti-Agent header required")
		return
	}
	csr, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		httpx.Error(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	out, cert, err := s.ca.signIntermediate(csr, id)
	if err != nil {
		httpx.Error(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	na := cert.NotAfter
	s.touchAgent(r, func(a *agentInfo) { a.CANotAfter = &na })
	log.Printf("ca: issued %q serial %x to %s, valid until %s", cert.Subject.CommonName, cert.SerialNumber, r.RemoteAddr, cert.NotAfter.Format(time.RFC3339))
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(out)
}

func (s *server) listIssued(w http.ResponseWriter, r *http.Request) {
	ents, err := os.ReadDir(filepath.Join(s.ca.dir, "issued"))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, err.Error())
		return
	}
	type item struct {
		Subject   string    `json:"subject"`
		Serial    string    `json:"serial"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
		Expired   bool      `json:"expired"`
	}
	out := []item{}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".pem") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.ca.dir, "issued", e.Name()))
		if err != nil {
			continue
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			continue
		}
		out = append(out, item{c.Subject.CommonName, fmt.Sprintf("%x", c.SerialNumber), c.NotBefore, c.NotAfter, time.Now().After(c.NotAfter)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotBefore.After(out[j].NotBefore) })
	httpx.WriteJSON(w, http.StatusOK, out)
}
