package acmeserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCEPCESPoliciesAndWSTEPCSRAndModuleToggle(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewEnvelopeVault(kek)
	repo, _ := store.NewRepository(vault, "")
	auditLog := audit.NewLogger("", "cef")
	pkiEng := pki.NewEngine(repo, vault, "http://localhost:8080")
	authMgr := auth.NewManager(kek, repo, vault)

	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, err := repo.CreateTenant(super, "ad-corp", "AD Corp AG", "ad@corp.ch")
	if err != nil {
		t.Fatal(err)
	}
	tScope := store.AccessScope{TenantID: ten.ID, Actor: "test"}
	rootCA, err := pkiEng.CreateRootCA(tScope, ten.ID, "corp-root", "Corp Root G1", "AD Corp AG", "ECDSA-P384", "RootPass#2026!", 15)
	if err != nil {
		t.Fatal(err)
	}
	subCA, err := pkiEng.CreateIssuingSubCAFromRoot(tScope, ten.ID, rootCA.ID, "RootPass#2026!", "corp-sub", "Corp Issuing CA", "AD Corp AG", "ECDSA-P256", 5, []string{"corp.intern"})
	if err != nil {
		t.Fatal(err)
	}

	pwHash, _ := acrypto.HashPassword("GpoSecret#2026")
	_ = repo.SaveADEnrollmentConfig(super, &store.ADEnrollmentConfig{
		TenantID:              ten.ID,
		IssuingCAID:           subCA.ID,
		AllowComputerTemplate: true,
		AllowUserTemplate:     true,
		EmbedSIDExtension:     true,
		ValidityDays:          365,
		ProvisionerUser:       "autocert-gpo",
		ProvisionerPassHash:   pwHash,
	})

	h := NewCEPCESHandler("https://pki.corp.intern:8445", repo, pkiEng, authMgr, auditLog).Handler()

	// 1. With the module disabled (default), port 8445 must reject with 503 Service Unavailable
	reqOff := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP", strings.NewReader("<Envelope/>"))
	recOff := httptest.NewRecorder()
	h.ServeHTTP(recOff, reqOff)
	if recOff.Code != http.StatusServiceUnavailable {
		t.Fatalf("erwartet HTTP 503 bei deaktiviertem WinCA-Modul, erhalten: %d", recOff.Code)
	}

	// 2. Enable the module globally -> CEP GetPolicies returns AD templates
	_ = repo.SetWinCAEnabled(super, true)
	cepSOAP := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken><wsse:Username>autocert-gpo</wsse:Username><wsse:Password>GpoSecret#2026</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header><s:Body/></s:Envelope>`
	reqCEP := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP", strings.NewReader(cepSOAP))
	recCEP := httptest.NewRecorder()
	h.ServeHTTP(recCEP, reqCEP)
	if recCEP.Code != http.StatusOK || !strings.Contains(recCEP.Body.String(), "AutoCert-Computer") {
		t.Fatalf("CEP GetPolicies fehlgeschlagen (%d): %s", recCEP.Code, recCEP.Body.String())
	}

	// 3. Echtes PKCS#10 CSR per MS-WSTEP RequestSecurityToken signieren inkl. Strong-SID Extension
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "ws01.corp.intern"},
		DNSNames: []string{"ws01.corp.intern"},
	}, key)
	csrB64 := base64.StdEncoding.EncodeToString(csrDER)

	cesSOAP := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken><wsse:Username>autocert-gpo</wsse:Username><wsse:Password>GpoSecret#2026</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header><s:Body><RequestSecurityToken><BinarySecurityToken>` + csrB64 + `</BinarySecurityToken><CertificateTemplate>AutoCert-Computer</CertificateTemplate><ObjectSID>S-1-5-21-1001-2002-3003-1105</ObjectSID></RequestSecurityToken></s:Body></s:Envelope>`
	reqCES := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", bytes.NewBufferString(cesSOAP))
	recCES := httptest.NewRecorder()
	h.ServeHTTP(recCES, reqCES)
	if recCES.Code != http.StatusOK || !strings.Contains(recCES.Body.String(), "RequestedSecurityToken") {
		t.Fatalf("CES WSTEP fehlgeschlagen (%d): %s", recCES.Code, recCES.Body.String())
	}

	// Check that the SID extension 1.3.6.1.4.1.311.25.2 is in the certificate
	certs := repo.ListCertificates(tScope)
	if len(certs) != 1 || !strings.Contains(certs[0].CommonName, "ws01.corp.intern") {
		t.Fatalf("erwartet 1 ausgestelltes AD-Zertifikat, gefunden: %d", len(certs))
	}
	parsedCert, err := pki.ParseCertPEM(certs[0].CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	foundSID := false
	for _, ext := range parsedCert.Extensions {
		if ext.Id.String() == "1.3.6.1.4.1.311.25.2" {
			foundSID = true
		}
	}
	if !foundSID {
		t.Fatal("Microsoft Strong Certificate Mapping SID Extension (1.3.6.1.4.1.311.25.2) fehlt im Zertifikat")
	}
	if !parsedCert.BasicConstraintsValid || parsedCert.IsCA {
		t.Fatalf("issued AD cert must have BasicConstraintsValid=true and IsCA=false")
	}

	// 4. Disallowed template (AllowDCTemplate=false) and unknown template must be rejected with 403
	for _, badTpl := range []string{"AutoCert-DomainController", "Evil-Custom-Template"} {
		badSOAP := strings.ReplaceAll(cesSOAP, "<CertificateTemplate>AutoCert-Computer</CertificateTemplate>", "<CertificateTemplate>"+badTpl+"</CertificateTemplate>")
		reqBad := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(badSOAP))
		recBad := httptest.NewRecorder()
		h.ServeHTTP(recBad, reqBad)
		if recBad.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden for template %q, got %d (%s)", badTpl, recBad.Code, recBad.Body.String())
		}
	}

	// 5. With EmbedSIDExtension=false, ObjectSID must NOT be embedded
	_ = repo.SaveADEnrollmentConfig(super, &store.ADEnrollmentConfig{
		TenantID:              ten.ID,
		IssuingCAID:           subCA.ID,
		AllowComputerTemplate: true,
		EmbedSIDExtension:     false,
		ValidityDays:          365,
		ProvisionerUser:       "autocert-gpo",
		ProvisionerPassHash:   pwHash,
	})
	reqNoSID := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(cesSOAP))
	recNoSID := httptest.NewRecorder()
	h.ServeHTTP(recNoSID, reqNoSID)
	if recNoSID.Code != http.StatusOK {
		t.Fatalf("expected 200 with EmbedSIDExtension=false, got %d (%s)", recNoSID.Code, recNoSID.Body.String())
	}
	allCerts := repo.ListCertificates(tScope)
	var latest *store.Certificate
	for _, c := range allCerts {
		if latest == nil || c.CreatedAt.After(latest.CreatedAt) || c.ID != certs[0].ID {
			latest = c
		}
	}
	parsedNoSID, err := pki.ParseCertPEM(latest.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range parsedNoSID.Extensions {
		if ext.Id.String() == "1.3.6.1.4.1.311.25.2" {
			t.Fatal("SID extension must not be present when EmbedSIDExtension=false")
		}
	}
}
