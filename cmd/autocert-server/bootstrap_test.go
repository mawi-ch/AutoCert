package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServerTLSCertFollowsBaseDomain(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := ensureServerTLSCert(crt, key, "localhost"); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(crt)
	if err := ensureServerTLSCert(crt, key, "localhost"); err != nil {
		t.Fatal(err)
	}
	if same, _ := os.ReadFile(crt); !bytes.Equal(first, same) {
		t.Error("certificate regenerated without a name change")
	}
	if err := ensureServerTLSCert(crt, key, "pki.example.ch"); err != nil {
		t.Fatal(err)
	}
	renewed, _ := os.ReadFile(crt)
	if bytes.Equal(first, renewed) || bootstrapCertNeedsRenewal(renewed, "pki.example.ch") {
		t.Error("certificate not regenerated after a name change")
	}
	// Unreadable files (e.g. a different format) are treated as provided by the operator.
	if bootstrapCertNeedsRenewal([]byte("no PEM"), "other.example.ch") {
		t.Error("foreign file detected as due for renewal")
	}
}

// Agents trust the bootstrap CA from ca.crt: a renewed server certificate must verify against the old bundle.
func TestBootstrapRenewalKeepsAgentsTrusting(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := ensureServerTLSCert(crt, key, "pki.example.ch"); err != nil {
		t.Fatal(err)
	}
	bundle, _ := os.ReadFile(crt) // what agents get in ca.crt
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(bundle)

	// Replace the server certificate with one that is due for renewal.
	ca, caKey, err := loadBootstrapCA(filepath.Join(dir, bootstrapCAFile), filepath.Join(dir, bootstrapCAKey))
	if err != nil {
		t.Fatal(err)
	}
	old, _ := x509.ParseCertificate(firstPEM(bundle))
	old.NotAfter = time.Now().Add(10 * 24 * time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, old, ca, old.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)

	if err := ensureServerTLSCert(crt, key, "pki.example.ch"); err != nil {
		t.Fatal(err)
	}
	renewedPEM, _ := os.ReadFile(crt)
	renewed, _ := x509.ParseCertificate(firstPEM(renewedPEM))
	if renewed.NotAfter.Before(time.Now().Add(300 * 24 * time.Hour)) {
		t.Fatal("certificate not renewed")
	}
	if _, err := renewed.Verify(x509.VerifyOptions{Roots: roots, DNSName: "pki.example.ch"}); err != nil {
		t.Fatalf("agent with the old ca.crt rejects the renewed certificate: %v", err)
	}
	if _, err := tls.LoadX509KeyPair(crt, key); err != nil {
		t.Fatalf("certificate and key do not match: %v", err)
	}
	// The CA may only vouch for the server's own names.
	other := *renewed
	other.DNSNames = []string{"bank.example.com"}
	if der, err := x509.CreateCertificate(rand.Reader, &other, ca, renewed.PublicKey, caKey); err == nil {
		c, _ := x509.ParseCertificate(der)
		if _, err := c.Verify(x509.VerifyOptions{Roots: roots, DNSName: "bank.example.com"}); err == nil {
			t.Fatal("bootstrap CA is not name-constrained")
		}
	}
}

// Installations from before the bootstrap CA: the CA is created right away, the current certificate stays.
func TestBootstrapCACreatedForLegacyCertificate(t *testing.T) {
	dir := t.TempDir()
	crt, key := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "localhost", Organization: []string{bootstrapOrg}},
		DNSNames: []string{"localhost"}, NotBefore: time.Now(), NotAfter: time.Now().AddDate(0, 0, 200)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(priv)
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
	before, _ := os.ReadFile(crt)
	if err := ensureServerTLSCert(crt, key, "localhost"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(crt); !bytes.Equal(before, after) {
		t.Error("legacy certificate replaced before it is due")
	}
	if _, err := os.Stat(filepath.Join(dir, bootstrapCAFile)); err != nil {
		t.Errorf("bootstrap CA not created: %v", err)
	}
}
