package acmeserver

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

// tlsALPNCert builds an RFC 8737 validation certificate.
func tlsALPNCert(t *testing.T, names []string, keyAuth string, critical bool) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sum := sha256.Sum256([]byte(keyAuth))
	val, _ := asn1.Marshal(sum[:])
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acme"}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: oidACMEIdentifier, Critical: critical, Value: val}}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestCheckTLSALPN01Cert(t *testing.T) {
	const domain, keyAuth = "fw.alpha.intern", "token.thumb"
	if err := checkTLSALPN01Cert(tlsALPNCert(t, []string{"FW.alpha.intern"}, keyAuth, true), domain, keyAuth); err != nil {
		t.Fatalf("valid certificate rejected: %v", err)
	}
	for name, c := range map[string]*x509.Certificate{
		"wrong key authorization": tlsALPNCert(t, []string{domain}, "other.thumb", true),
		"non-critical extension":  tlsALPNCert(t, []string{domain}, keyAuth, false),
		"second name":             tlsALPNCert(t, []string{domain, "x.alpha.intern"}, keyAuth, true),
		"other name":              tlsALPNCert(t, []string{"x.alpha.intern"}, keyAuth, true),
	} {
		if checkTLSALPN01Cert(c, domain, keyAuth) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
