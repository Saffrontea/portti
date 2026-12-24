package main

// Gateway CA lifecycle: generate a key locally, send only a CSR to ptctl,
// and keep {intermediate cert, root cert, key} in ONE file so ptproxy never
// sees a cert and key from different generations.

import (
	"bytes"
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
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type bundle struct {
	inter, root *x509.Certificate
	key         *ecdsa.PrivateKey
}

func parseBundle(b []byte) (*bundle, error) {
	var bd bundle
	var certs []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		switch blk.Type {
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(blk.Bytes)
			if err != nil {
				return nil, err
			}
			certs = append(certs, c)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, err
			}
			ek, ok := k.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errors.New("bundle: key is not ECDSA")
			}
			bd.key = ek
		}
	}
	if len(certs) != 2 || bd.key == nil {
		return nil, errors.New("bundle: want 2 certificates and 1 key")
	}
	bd.inter, bd.root = certs[0], certs[1]
	if !bd.key.PublicKey.Equal(bd.inter.PublicKey) {
		return nil, errors.New("bundle: key does not match intermediate")
	}
	return &bd, nil
}

// needsRenewal: missing/broken, not signed by the current root, or < 1/3 of lifetime left.
func needsRenewal(b []byte, root *x509.Certificate, now time.Time) (bool, string) {
	bd, err := parseBundle(b)
	if err != nil {
		return true, err.Error()
	}
	if !bd.root.Equal(root) || bd.inter.CheckSignatureFrom(root) != nil {
		return true, "root changed"
	}
	life := bd.inter.NotAfter.Sub(bd.inter.NotBefore)
	if left := bd.inter.NotAfter.Sub(now); left < life/3 {
		return true, fmt.Sprintf("expires in %s", left.Round(time.Minute))
	}
	return false, ""
}

func (a *agent) fetchRoot() (*x509.Certificate, []byte, error) {
	resp, err := a.client.Get(a.ctl + "/api/ca/root.pem")
	if err != nil {
		return nil, nil, fmt.Errorf("ca root: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("ca root: %s %v", resp.Status, err)
	}
	blk, _ := pem.Decode(body)
	if blk == nil {
		return nil, nil, errors.New("ca root: not PEM")
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("ca root: %w", err)
	}
	if !c.IsCA {
		return nil, nil, errors.New("ca root: not a CA certificate")
	}
	return c, body, nil
}

// fixPerms: dir 0750 / file 0640, group = the signer's group (ptproxy's
// signer process, running as that group, openat(2)s the bundle; the proxy's
// worker and broker run as another account and cannot read the key).
func (a *agent) fixPerms() error {
	dirMode, fileMode, gid := os.FileMode(0o700), os.FileMode(0o600), 0
	if a.bundleGID >= 0 {
		dirMode, fileMode, gid = 0o750, 0o640, a.bundleGID
	}
	dir := filepath.Dir(a.bundlePath)
	for _, x := range []struct {
		p string
		m os.FileMode
	}{{dir, dirMode}, {a.bundlePath, fileMode}} {
		if err := os.Chown(x.p, 0, gid); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Chmod(x.p, x.m); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func (a *agent) ensureGatewayCA() error {
	root, rootPEM, err := a.fetchRoot()
	if err != nil {
		return err
	}
	cur, _ := os.ReadFile(a.bundlePath)
	renew, why := needsRenewal(cur, root, time.Now())
	if !renew {
		return a.fixPerms()
	}
	if len(cur) == 0 {
		why = "no bundle yet"
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: a.id},
	}, key)
	if err != nil {
		return err
	}
	req, err := a.request("POST", "/api/ca/intermediate", bytes.NewReader(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})))
	if err != nil {
		return err
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("ca sign: %w", err)
	}
	defer resp.Body.Close()
	interPEM, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return fmt.Errorf("ca sign: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ca sign: %s: %s", resp.Status, bytes.TrimSpace(interPEM))
	}

	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	var out bytes.Buffer
	out.Write(interPEM)
	out.Write(rootPEM)
	pem.Encode(&out, &pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	// Trust nothing we got back until it checks out against the root.
	bd, err := parseBundle(out.Bytes())
	if err != nil {
		return fmt.Errorf("ca sign: %w", err)
	}
	if err := bd.inter.CheckSignatureFrom(root); err != nil {
		return fmt.Errorf("ca sign: issued cert not signed by root: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(a.bundlePath), 0o700); err != nil {
		return err
	}
	if err := writeAtomic(a.bundlePath, out.Bytes(), 0o600); err != nil {
		return err
	}
	if err := a.fixPerms(); err != nil {
		return err
	}
	log.Printf("gateway CA renewed (%s): %q serial %x valid until %s", why, bd.inter.Subject.CommonName, bd.inter.SerialNumber, bd.inter.NotAfter.Format(time.RFC3339))
	return nil
}
