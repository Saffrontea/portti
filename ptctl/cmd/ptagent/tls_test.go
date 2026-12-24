package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func mkCert(t *testing.T, tmpl, parent *x509.Certificate, pub *ecdsa.PublicKey, signer *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestNeedsRenewal(t *testing.T) {
	now := time.Now()
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rt := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 1000), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, rootPEM := mkCert(t, rt, rt, &rk.PublicKey, rk)

	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	it := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "gw"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(29 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	_, interPEM := mkCert(t, it, root, &ik.PublicKey, rk)
	kder, _ := x509.MarshalPKCS8PrivateKey(ik)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	good := bytes.Join([][]byte{interPEM, rootPEM, keyPEM}, nil)

	if r, why := needsRenewal(good, root, now); r {
		t.Fatalf("fresh bundle should not renew: %s", why)
	}
	// 30h lifetime; at now+21h only 8h (< 10h) left
	if r, _ := needsRenewal(good, root, now.Add(21*time.Hour)); !r {
		t.Error("should renew when < 1/3 lifetime left")
	}
	if r, _ := needsRenewal(nil, root, now); !r {
		t.Error("missing bundle should renew")
	}
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := mkCert(t, rt, rt, &otherKey.PublicKey, otherKey)
	if r, why := needsRenewal(good, other, now); !r || !strings.Contains(why, "root") {
		t.Errorf("root change should renew, got %v %q", r, why)
	}
	okd, _ := x509.MarshalPKCS8PrivateKey(otherKey)
	mismatched := bytes.Join([][]byte{interPEM, rootPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: okd})}, nil)
	if r, why := needsRenewal(mismatched, root, now); !r || !strings.Contains(why, "match") {
		t.Errorf("key mismatch should renew, got %v %q", r, why)
	}
}
