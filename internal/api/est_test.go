package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestESTEnrollment(t *testing.T) {
	e := newRBACEnv(t)
	body := map[string]any{"label": "Switches", "issuing_ca_id": e.subID, "validity_days": 30, "allowed_domains": []string{"*.net.test.intern"}}
	if code, _ := e.do("tauditor", "POST", "/api/v1/est-profiles", body); code != 403 {
		t.Fatalf("auditor must not create EST profiles, got %d", code)
	}
	code, resp := e.do("pki", "POST", "/api/v1/est-profiles", body)
	if code != 201 {
		t.Fatalf("create: %d %s", code, resp)
	}
	var created struct {
		Username, Password string
	}
	_ = json.Unmarshal([]byte(resp), &created)
	if created.Username != "switches" || len(created.Password) < 30 {
		t.Fatalf("unexpected credentials %+v", created)
	}
	if _, list := e.do("tauditor", "GET", "/api/v1/est-profiles", nil); strings.Contains(list, "password") || !strings.Contains(list, "switches") {
		t.Fatalf("list must show the profile without its password hash: %s", list)
	}

	h := e.plat.BuildEnrollmentHandler()
	est := func(method, path, user, pass string, payload []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/.well-known/est/switches/"+path, bytes.NewReader(payload))
		req.RemoteAddr = "10.0.0.9:5555"
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	sub, _ := e.plat.Repo.GetCA(store.AccessScope{TenantID: e.tenant.ID}, e.subID)
	subBlk, _ := pem.Decode([]byte(sub.CertPEM))
	if rec := est("GET", "cacerts", "", "", nil); rec.Code != 200 || !bytes.Contains(b64(t, rec.Body.String()), subBlk.Bytes) {
		t.Fatalf("cacerts must return the issuing CA: %d", rec.Code)
	}

	csr := func(names ...string) []byte {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names}, key)
		return []byte(base64.StdEncoding.EncodeToString(der))
	}
	if rec := est("POST", "simpleenroll", "", "", csr("sw1.net.test.intern")); rec.Code != 401 || rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("missing credentials: %d", rec.Code)
	}
	if rec := est("POST", "simpleenroll", "switches", "wrong", csr("sw1.net.test.intern")); rec.Code != 401 {
		t.Fatalf("wrong password: %d", rec.Code)
	}
	if rec := est("POST", "simpleenroll", "switches", created.Password, csr("sw1.example.com")); rec.Code != 403 {
		t.Fatalf("foreign domain must be refused: %d %s", rec.Code, rec.Body)
	}
	if rec := est("POST", "simplereenroll", "switches", created.Password, csr("sw1.net.test.intern")); rec.Code != 403 {
		t.Fatalf("re-enrollment without a current certificate must be refused: %d", rec.Code)
	}
	rec := est("POST", "simpleenroll", "switches", created.Password, csr("sw1.net.test.intern"))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/pkcs7-mime") {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var issued *store.Certificate
	for _, c := range e.plat.Repo.ListCertificates(store.AccessScope{TenantID: e.tenant.ID}) {
		if c.Owner == "est:switches" {
			issued = c
		}
	}
	if issued == nil {
		t.Fatal("issued certificate not stored")
	}
	leaf, _ := pem.Decode([]byte(issued.CertPEM))
	if !bytes.Contains(b64(t, rec.Body.String()), leaf.Bytes) {
		t.Fatal("response must contain the issued certificate")
	}
	// Re-enrollment with the device certificate as TLS client authentication needs no password (RFC 7030 §3.3.2).
	issuedLeaf, _ := x509.ParseCertificate(leaf.Bytes)
	foreignKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	foreignTmpl := &x509.Certificate{SerialNumber: issuedLeaf.SerialNumber, Subject: issuedLeaf.Subject, DNSNames: issuedLeaf.DNSNames,
		NotBefore: issuedLeaf.NotBefore, NotAfter: issuedLeaf.NotAfter}
	foreignDER, _ := x509.CreateCertificate(rand.Reader, foreignTmpl, foreignTmpl, &foreignKey.PublicKey, foreignKey)
	foreignLeaf, _ := x509.ParseCertificate(foreignDER)
	withCert := func(c *x509.Certificate, names ...string) int {
		req := httptest.NewRequest("POST", "/.well-known/est/switches/simplereenroll", bytes.NewReader(csr(names...)))
		req.RemoteAddr = "10.0.0.9:5555"
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := withCert(issuedLeaf, "sw1.net.test.intern"); code != 200 {
		t.Fatalf("re-enrollment with the device certificate: %d", code)
	}
	if code := withCert(issuedLeaf, "sw9.net.test.intern"); code != 403 {
		t.Fatalf("device certificate may only renew its own names: %d", code)
	}
	if code := withCert(foreignLeaf, "sw1.net.test.intern"); code != 401 {
		t.Fatalf("a self-made certificate with the same serial must not authenticate: %d", code)
	}
	if code := est("POST", "simpleenroll", "", "", csr("sw1.net.test.intern")).Code; code != 401 {
		t.Fatalf("simpleenroll still needs the password: %d", code)
	}
	if rec := est("POST", "simplereenroll", "switches", created.Password, csr("sw1.net.test.intern")); rec.Code != 200 {
		t.Fatalf("re-enrollment with the same names: %d %s", rec.Code, rec.Body)
	}
	if rec := est("POST", "simplereenroll", "switches", created.Password, csr("sw1.net.test.intern", "sw2.net.test.intern")); rec.Code != 403 {
		t.Fatalf("re-enrollment with other names must be refused: %d", rec.Code)
	}
	if rec := est("GET", "cacerts", "", "", nil); rec.Code != http.StatusOK {
		t.Fatal("cacerts must stay public")
	}
	if rec := est("GET", "csrattrs", "", "", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("csrattrs without prescribed attributes must answer 204, got %d", rec.Code)
	}
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestESTClientAuthProfile(t *testing.T) {
	e := newRBACEnv(t)
	body := map[string]any{"label": "printers", "issuing_ca_id": e.subID, "validity_days": 30, "allowed_domains": []string{"*.print.test.intern"}, "cert_profile": "email"}
	if code, _ := e.do("pki", "POST", "/api/v1/est-profiles", body); code != 400 {
		t.Fatalf("unknown certificate profile must be refused, got %d", code)
	}
	body["cert_profile"] = "tls_client"
	code, resp := e.do("pki", "POST", "/api/v1/est-profiles", body)
	if code != 201 || !strings.Contains(resp, `"cert_profile":"tls_client"`) {
		t.Fatalf("create: %d %s", code, resp)
	}
	var created struct{ Password string }
	_ = json.Unmarshal([]byte(resp), &created)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "prn1.print.test.intern"}, DNSNames: []string{"prn1.print.test.intern"}}, key)
	req := httptest.NewRequest("POST", "/.well-known/est/printers/simpleenroll", strings.NewReader(base64.StdEncoding.EncodeToString(der)))
	req.RemoteAddr = "10.0.0.9:5555"
	req.SetBasicAuth("printers", created.Password)
	rec := httptest.NewRecorder()
	e.plat.BuildEnrollmentHandler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	for _, c := range e.plat.Repo.ListCertificates(store.AccessScope{TenantID: e.tenant.ID}) {
		if c.Owner != "est:printers" {
			continue
		}
		blk, _ := pem.Decode([]byte(c.CertPEM))
		leaf, _ := x509.ParseCertificate(blk.Bytes)
		if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
			t.Fatalf("802.1X profile must issue clientAuth only, got %v", leaf.ExtKeyUsage)
		}
		return
	}
	t.Fatal("certificate not stored")
}
