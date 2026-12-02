package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func testCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func testLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, eku x509.ExtKeyUsage) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "agent01"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		ExtKeyUsage:  []x509.ExtKeyUsage{eku},
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestVerifyAgentChain(t *testing.T) {
	root, rootKey, rootPEM := testCA(t, "Root", nil, nil)
	sub, subKey, subPEM := testCA(t, "Sub", root, rootKey)
	cas := []*store.CertificateAuthority{{CertPEM: subPEM, ChainPEM: subPEM + rootPEM}}

	good := testLeaf(t, sub, subKey, x509.ExtKeyUsageClientAuth)
	if err := verifyAgentChain(good, nil, cas, time.Now()); err != nil {
		t.Fatalf("gültiges Agent-Zertifikat abgelehnt: %v", err)
	}

	serverOnly := testLeaf(t, sub, subKey, x509.ExtKeyUsageServerAuth)
	if err := verifyAgentChain(serverOnly, nil, cas, time.Now()); err == nil {
		t.Fatal("Zertifikat ohne clientAuth-EKU muss abgelehnt werden")
	}

	// Fremde CA (nicht im Mandanten) darf nicht vertrauenswürdig sein – auch nicht, wenn der Client sie mitsendet.
	otherRoot, otherKey, _ := testCA(t, "Evil Root", nil, nil)
	evil := testLeaf(t, otherRoot, otherKey, x509.ExtKeyUsageClientAuth)
	if err := verifyAgentChain(evil, []*x509.Certificate{otherRoot}, cas, time.Now()); err == nil {
		t.Fatal("Zertifikat einer fremden CA muss abgelehnt werden")
	}

	if err := verifyAgentChain(good, nil, nil, time.Now()); err == nil {
		t.Fatal("ohne Mandanten-CA darf kein Agent akzeptiert werden")
	}

	if err := verifyAgentChain(good, nil, cas, time.Now().Add(48*time.Hour)); err == nil {
		t.Fatal("abgelaufenes Zertifikat muss abgelehnt werden")
	}
}
