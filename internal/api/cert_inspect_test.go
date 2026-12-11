package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/pki"
	"golang.org/x/crypto/ocsp"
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
		res, _ := inspectCertificate(inspectInput{CertPEM: lh.pem, ChainPEM: sub.pem + root.pem, Now: lh.cert.NotAfter.Add(-36 * time.Hour)})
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

// Via the API: an internally issued certificate is green, foreign IDs return 404, no keys in the response.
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

func TestInspectRichFieldsPKCS7AndOnlineOCSP(t *testing.T) {
	ca := mkCert(t, "Inspect CA", nil, true, time.Now().Add(365*24*time.Hour), nil)

	// Leaf with PKINIT KDC EKU, UPN otherName, AD SID, CT-SCT list (2 entries), SKI/AKI, OCSP URL
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var ocspSrvURL string
	ocspSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		respBytes, _ := ocsp.CreateResponse(ca.cert, ca.cert, ocsp.Response{
			Status:       ocsp.Good,
			SerialNumber: big.NewInt(777),
			ThisUpdate:   time.Now().Add(-time.Minute),
			NextUpdate:   time.Now().Add(time.Hour),
		}, ca.key)
		w.Header().Set("Content-Type", "application/ocsp-response")
		_, _ = w.Write(respBytes)
	}))
	defer ocspSrv.Close()
	ocspSrvURL = ocspSrv.URL

	// Build minimal SAN with UPN otherName + DNSName
	upnVal, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("dc01$@corp.local")})
	upnExplicit, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: upnVal})
	oidBytes, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3})
	otherNameDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(oidBytes, upnExplicit...)})
	sanSeqDER, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: append(otherNameDER, func() []byte {
		b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("dc01.corp.local")})
		return b
	}()...)})

	// Build CT SCT extension wrapping 2 tiny SCT entries
	sct1 := []byte{0x01, 0x02, 0x03}
	sct2 := []byte{0x04, 0x05}
	var list bytesBuilder
	list.writeU16(len(sct1) + len(sct2) + 4)
	list.writeU16(len(sct1))
	list.writeBytes(sct1)
	list.writeU16(len(sct2))
	list.writeBytes(sct2)
	sctExtVal, _ := asn1.Marshal(list.data)

	tpl := &x509.Certificate{
		SerialNumber:       big.NewInt(777),
		Subject:            pkix.Name{CommonName: "dc01.corp.local"},
		NotBefore:          time.Now().Add(-time.Hour),
		NotAfter:           time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 2, 3, 5}}, // PKINIT KDC
		SubjectKeyId:       []byte{0xaa, 0xbb},
		OCSPServer:         []string{ocspSrvURL},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanSeqDER},
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}, Value: sctExtVal},
		},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.10")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	res, err := inspectCertificate(inspectInput{CertPEM: leafPEM, TenantCAPEMs: []string{ca.pem}, Now: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if res.Leaf.SHA1 == "" || res.Leaf.SPKISHA256B64 == "" || res.Leaf.SKI != "AABB" {
		t.Fatalf("missing SHA1/SPKI/SKI in summary: %+v", res.Leaf)
	}
	if res.CTSCTCount != 2 {
		t.Fatalf("CTSCTCount = %d, want 2", res.CTSCTCount)
	}
	if !strings.Contains(strings.Join(res.ExtKeyUsage, ","), "PKINIT KDC") {
		t.Fatalf("expected PKINIT KDC in ExtKeyUsage: %+v", res.ExtKeyUsage)
	}
	if !strings.Contains(strings.Join(res.SANOtherNames, ","), "UPN: dc01$@corp.local") {
		t.Fatalf("expected UPN in SANOtherNames: %+v", res.SANOtherNames)
	}
	oc := checkOf(&testing.T{}, &certInspection{Checks: []certCheck{checkOCSPOnline(t.Context(), ocspSrv.Client(), res)}}, "ocsp_online")
	if oc.Status != "ok" {
		t.Fatalf("expected online OCSP check ok, got %+v", oc)
	}

	p7b, err := pki.BuildPKCS7DegenerateDER(leafPEM, ca.pem)
	if err != nil || len(p7b) < 64 {
		t.Fatalf("BuildPKCS7DegenerateDER failed: len=%d err=%v", len(p7b), err)
	}
}

func TestInspectSelfSignedRootCAHasEmptyJSONChain(t *testing.T) {
	far := time.Now().Add(10 * 365 * 24 * time.Hour)
	root := mkCert(t, "Root CA", nil, true, far, nil)
	res, err := inspectCertificate(inspectInput{
		CertPEM:      root.pem,
		ChainPEM:     root.pem,
		TenantCAPEMs: []string{root.pem},
		Internal:     true,
		Now:          time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Chain == nil || len(res.Chain) != 0 {
		t.Fatalf("expected non-nil empty chain for self-signed Root CA, got %#v", res.Chain)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"chain":[]`) {
		t.Fatalf("expected JSON to encode empty chain array, got: %s", string(raw))
	}
}

type bytesBuilder struct{ data []byte }

func (b *bytesBuilder) writeU16(v int) {
	b.data = binary.BigEndian.AppendUint16(b.data, uint16(v))
}

func (b *bytesBuilder) writeBytes(p []byte) {
	b.data = append(b.data, p...)
}
