package api

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/ocsp"
)

// TestRevocationFlow: Sperren über die API -> CRL auf :8080 enthält die Seriennummer, OCSP meldet "revoked".
func TestRevocationFlow(t *testing.T) {
	e := newRBACEnv(t)
	code, body := e.do("pki", "GET", "/api/v1/certificates/"+e.certID, nil)
	var detail struct {
		CertPEM  string `json:"cert_pem"`
		ChainPEM string `json:"chain_pem"`
	}
	_ = json.Unmarshal([]byte(body), &detail)
	leafBlock, _ := pem.Decode([]byte(detail.CertPEM))
	issuerBlock, _ := pem.Decode([]byte(detail.ChainPEM))
	if code != 200 || leafBlock == nil || issuerBlock == nil {
		t.Fatalf("Detail: %d %s", code, body)
	}
	leaf, _ := x509.ParseCertificate(leafBlock.Bytes)
	issuer, _ := x509.ParseCertificate(issuerBlock.Bytes)

	pub := func(method, path string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.RemoteAddr = "10.0.0.7:4444"
		req.Header.Set("Content-Type", "application/ocsp-request")
		rec := httptest.NewRecorder()
		e.pub.ServeHTTP(rec, req)
		return rec
	}
	ocspStatus := func() int {
		reqDER, err := ocsp.CreateRequest(leaf, issuer, nil)
		if err != nil {
			t.Fatal(err)
		}
		rec := pub("POST", "/ocsp/s", reqDER)
		resp, err := ocsp.ParseResponseForCert(rec.Body.Bytes(), leaf, issuer)
		if err != nil {
			t.Fatalf("OCSP-Antwort (HTTP %d) nicht lesbar: %v", rec.Code, err)
		}
		return resp.Status
	}

	if s := ocspStatus(); s != ocsp.Good {
		t.Fatalf("vor dem Sperren: OCSP-Status %d statt good", s)
	}
	if code, body := e.do("pki", "POST", "/api/v1/certificates/"+e.certID+"/revoke", map[string]int{"reason": 1}); code != 200 {
		t.Fatalf("Sperren: %d %s", code, body)
	}
	if s := ocspStatus(); s != ocsp.Revoked {
		t.Fatalf("nach dem Sperren: OCSP-Status %d statt revoked", s)
	}
	rec := pub("GET", "/crl/s.crl", nil)
	crl, err := x509.ParseRevocationList(rec.Body.Bytes())
	if err != nil || crl.CheckSignatureFrom(issuer) != nil {
		t.Fatalf("CRL ungültig: HTTP %d %v", rec.Code, err)
	}
	found := false
	for _, r := range crl.RevokedCertificateEntries {
		found = found || r.SerialNumber.Cmp(leaf.SerialNumber) == 0
	}
	if !found {
		t.Fatal("gesperrte Seriennummer fehlt in der CRL")
	}
}
