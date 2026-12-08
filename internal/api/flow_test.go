package api

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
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
	reqDER, err := ocsp.CreateRequest(leaf, issuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	query := func(der []byte) *ocsp.Response {
		rec := pub("POST", "/ocsp/s", der)
		resp, err := ocsp.ParseResponseForCert(rec.Body.Bytes(), leaf, issuer)
		if err != nil {
			t.Fatalf("OCSP-Antwort (HTTP %d) nicht lesbar: %v", rec.Code, err)
		}
		return resp
	}

	if s := query(reqDER).Status; s != ocsp.Good {
		t.Fatalf("vor dem Sperren: OCSP-Status %d statt good", s)
	}
	// Nonce (RFC 8954): dieselbe Anfrage mit requestExtensions [2] muss den Nonce unverändert zurückgeben.
	var parsed struct {
		TBS struct{ List []asn1.RawValue }
	}
	if _, err := asn1.Unmarshal(reqDER, &parsed); err != nil {
		t.Fatal(err)
	}
	nonce := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}, Value: []byte{0x04, 0x04, 1, 2, 3, 4}}
	nonceReq, _ := asn1.Marshal(struct {
		TBS struct {
			List []asn1.RawValue
			Ext  []pkix.Extension `asn1:"explicit,tag:2"`
		}
	}{struct {
		List []asn1.RawValue
		Ext  []pkix.Extension `asn1:"explicit,tag:2"`
	}{parsed.TBS.List, []pkix.Extension{nonce}}})
	// x/crypto/ocsp gibt responseExtensions nicht heraus: die Antwort hier selbst zerlegen.
	nonceResp := pub("POST", "/ocsp/s", nonceReq).Body.Bytes()
	query(nonceReq) // Signatur und Status prüfen
	var outer struct {
		Status asn1.Enumerated
		Bytes  struct {
			Type  asn1.ObjectIdentifier
			Basic []byte
		} `asn1:"explicit,tag:0"`
	}
	var basic struct{ TBS asn1.RawValue }
	var data struct {
		ID        asn1.RawValue
		Produced  asn1.RawValue
		Responses asn1.RawValue
		Ext       []pkix.Extension `asn1:"optional,explicit,tag:1"`
	}
	_, err1 := asn1.Unmarshal(nonceResp, &outer)
	_, err2 := asn1.Unmarshal(outer.Bytes.Basic, &basic)
	_, err3 := asn1.Unmarshal(basic.TBS.FullBytes, &data)
	if err := errors.Join(err1, err2, err3); err != nil || len(data.Ext) != 1 || !data.Ext[0].Id.Equal(nonce.Id) || !bytes.Equal(data.Ext[0].Value, nonce.Value) {
		t.Errorf("Nonce nicht zurückgegeben: %v %+v", err, data.Ext)
	}
	// Fremder Aussteller in der CertID -> "unauthorized" statt einer Antwort für die falsche CA.
	foreign, _ := ocsp.CreateRequest(leaf, leaf, nil)
	var respErr ocsp.ResponseError
	if _, err := ocsp.ParseResponse(pub("POST", "/ocsp/s", foreign).Body.Bytes(), nil); !errors.As(err, &respErr) || respErr.Status != ocsp.Unauthorized {
		t.Errorf("fremder Aussteller: erwartet unauthorized, erhalten %v", err)
	}
	if code, body := e.do("pki", "POST", "/api/v1/certificates/"+e.certID+"/revoke", map[string]int{"reason": 1}); code != 200 {
		t.Fatalf("Sperren: %d %s", code, body)
	}
	if r := query(reqDER); r.Status != ocsp.Revoked || r.RevocationReason != ocsp.KeyCompromise {
		t.Fatalf("nach dem Sperren: OCSP-Status %d / Grund %d statt revoked / keyCompromise", r.Status, r.RevocationReason)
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
