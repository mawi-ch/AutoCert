package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

type testCert struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	pem    string
	keyPEM []byte
}

func mkCert(t *testing.T, cn string, parent *testCert, isCA bool, notAfter time.Time, cdp []string) *testCert {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, CRLDistributionPoints: cdp,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, DNSNames: []string{cn},
	}
	signer, signerCert := key, tpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return &testCert{cert: c, key: key,
		pem:    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		keyPEM: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})}
}

func checkOf(t *testing.T, res *certInspection, id string) certCheck {
	t.Helper()
	for _, c := range res.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("Prüfung %q fehlt: %+v", id, res.Checks)
	return certCheck{}
}

func TestInspectCertificate(t *testing.T) {
	far := time.Now().Add(400 * 24 * time.Hour)
	root := mkCert(t, "Root", nil, true, far, nil)
	sub := mkCert(t, "Sub", root, true, far, nil)
	leaf := mkCert(t, "web.test", sub, false, time.Now().Add(90*24*time.Hour), []string{"http://crl.example.ch/s.crl"})
	other := mkCert(t, "other", sub, false, far, nil)
	now := time.Now()

	t.Run("vollständige Kette, passender Schlüssel", func(t *testing.T) {
		res, err := inspectCertificate(inspectInput{CertPEM: leaf.pem, ChainPEM: sub.pem, TenantCAPEMs: []string{root.pem}, KeyPEM: leaf.keyPEM, Internal: true, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"chain", "validity", "key_match", "strength", "revocation_urls", "revoked"} {
			if c := checkOf(t, res, id); c.Status != "ok" {
				t.Errorf("%s: %s %v", id, c.Status, c.Args)
			}
		}
		if len(res.Chain) != 2 || !res.Chain[1].SelfSigned {
			t.Errorf("Kette: %+v", res.Chain)
		}
	})
	t.Run("Zwischenzertifikat fehlt", func(t *testing.T) {
		res, _ := inspectCertificate(inspectInput{CertPEM: leaf.pem, TenantCAPEMs: []string{root.pem}, Now: now})
		if c := checkOf(t, res, "chain"); c.Status != "fail" {
			t.Errorf("chain: %s", c.Status)
		}
		if c := checkOf(t, res, "key_match"); c.Status != "info" {
			t.Errorf("ohne Schlüssel: %s", c.Status)
		}
	})
	t.Run("falscher Schlüssel", func(t *testing.T) {
		res, _ := inspectCertificate(inspectInput{CertPEM: leaf.pem, ChainPEM: sub.pem + root.pem, KeyPEM: other.keyPEM, Now: now})
		if c := checkOf(t, res, "key_match"); c.Status != "fail" {
			t.Errorf("key_match: %s", c.Status)
		}
	})
	t.Run("localhost-CDP und bald abgelaufen", func(t *testing.T) {
		lh := mkCert(t, "lh", sub, false, time.Now().Add(5*24*time.Hour), []string{"http://localhost:8080/crl/s.crl"})
		res, _ := inspectCertificate(inspectInput{CertPEM: lh.pem, ChainPEM: sub.pem + root.pem, Now: now})
		if c := checkOf(t, res, "revocation_urls"); c.Status != "warn" || !strings.Contains(c.Args["url"], "localhost") {
			t.Errorf("revocation_urls: %+v", c)
		}
		if c := checkOf(t, res, "validity"); c.Status != "warn" {
			t.Errorf("validity: %+v", c)
		}
	})
	t.Run("abgelaufen, Kette trotzdem gültig", func(t *testing.T) {
		res, _ := inspectCertificate(inspectInput{CertPEM: leaf.pem, ChainPEM: sub.pem + root.pem, Now: now.Add(200 * 24 * time.Hour)})
		if c := checkOf(t, res, "validity"); c.Status != "fail" {
			t.Errorf("validity: %+v", c)
		}
		if c := checkOf(t, res, "chain"); c.Status != "ok" {
			t.Errorf("chain: %+v", c)
		}
	})
	t.Run("kein PEM", func(t *testing.T) {
		if _, err := inspectCertificate(inspectInput{CertPEM: "x", Now: now}); err == nil {
			t.Error("Fehler erwartet")
		}
	})
}

// Über die API: intern ausgestelltes Zertifikat ist grün, fremde IDs liefern 404, keine Schlüssel in der Antwort.
func TestInspectCertificateAPI(t *testing.T) {
	e := newRBACEnv(t)
	code, body := e.do("tauditor", "GET", "/api/v1/certificates/"+e.certID+"/inspect", nil)
	if code != 200 {
		t.Fatalf("inspect: %d %s", code, body)
	}
	if strings.Contains(body, "PRIVATE KEY") || strings.Contains(body, e.certKey) {
		t.Fatal("Antwort enthält Schlüsselmaterial")
	}
	var res certInspection
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"chain", "key_match", "validity"} {
		if c := checkOf(t, &res, id); c.Status != "ok" {
			t.Errorf("%s: %s %v", id, c.Status, c.Args)
		}
	}
	if code, _ := e.do("tauditor", "GET", "/api/v1/certificates/gibt-es-nicht/inspect", nil); code != 404 {
		t.Errorf("unbekannte ID: %d", code)
	}
}
