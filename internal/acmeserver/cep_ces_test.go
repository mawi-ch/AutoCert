package acmeserver

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/auth"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/netguard"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCEPCESPoliciesAndWSTEPCSRAndModuleToggle(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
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

	// 6. Unauthenticated request returns 401 with WWW-Authenticate: Basic
	reqUnauth := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CEP_UsernamePassword/service.svc/CEP", strings.NewReader("<Envelope/>"))
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized || !strings.Contains(recUnauth.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("expected 401 with Basic WWW-Authenticate, got %d (%q)", recUnauth.Code, recUnauth.Header().Get("WWW-Authenticate"))
	}

	// 7. Non-provisioner AD user: blocked from computer/DC templates (ESC1), allowed for strict ad_user only
	netguard.AllowLoopbackForTesting(t)
	srvLDAPS := httptest.NewUnstartedServer(nil)
	srvLDAPS.StartTLS()
	ldapsCert := srvLDAPS.TLS.Certificates
	srvLDAPS.Close()
	lnLDAPS, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: ldapsCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lnLDAPS.Close() })
	go func() {
		for {
			conn, cErr := lnLDAPS.Accept()
			if cErr != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var authedUser string
				buf := make([]byte, 4096)
				for {
					n, rErr := c.Read(buf)
					if rErr != nil || n == 0 {
						return
					}
					pkt := buf[:n]
					var msg asn1.RawValue
					var msgID int
					var op asn1.RawValue
					if rest, uErr := asn1.Unmarshal(pkt, &msg); uErr == nil && len(rest) == 0 {
						if rest2, idErr := asn1.Unmarshal(msg.Bytes, &msgID); idErr == nil {
							_, _ = asn1.Unmarshal(rest2, &op)
						}
					}
					if op.Class == asn1.ClassApplication && op.Tag == 0 { // BindRequest
						switch {
						case bytes.Contains(pkt, []byte("alice@corp.intern")) && bytes.Contains(pkt, []byte("UserSecret#2026!")):
							authedUser = "alice"
							_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
						case bytes.Contains(pkt, []byte("nosid@corp.intern")) && bytes.Contains(pkt, []byte("UserSecret#2026!")):
							authedUser = "nosid"
							_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
						default:
							_, _ = c.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 49, 0x04, 0x00, 0x04, 0x00})
							return
						}
						continue
					}
					if op.Class == asn1.ClassApplication && op.Tag == 3 { // SearchRequest
						tlv := func(tag byte, content []byte) []byte {
							ln := len(content)
							if ln < 0x80 {
								return append([]byte{tag, byte(ln)}, content...)
							}
							return append([]byte{tag, 0x81, byte(ln)}, content...)
						}
						idB, _ := asn1.Marshal(msgID)
						done := tlv(0x30, append(idB, tlv(0x65, []byte{0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})...))
						if msgID == 2 {
							pa := tlv(0x30, append(tlv(0x04, []byte("defaultNamingContext")), tlv(0x31, tlv(0x04, []byte("DC=corp,DC=intern")))...))
							entry := tlv(0x30, append(idB, tlv(0x64, append(tlv(0x04, []byte("")), tlv(0x30, pa)...))...))
							_, _ = c.Write(append(entry, done...))
						} else if msgID == 3 && authedUser == "alice" {
							sid := []byte{1, 5, 0, 0, 0, 0, 0, 5}
							for _, sub := range []uint32{21, 1001, 2002, 3003, 1105} {
								sid = binary.LittleEndian.AppendUint32(sid, sub)
							}
							pa1 := tlv(0x30, append(tlv(0x04, []byte("userPrincipalName")), tlv(0x31, tlv(0x04, []byte("alice@corp.intern")))...))
							pa2 := tlv(0x30, append(tlv(0x04, []byte("mail")), tlv(0x31, tlv(0x04, []byte("alice@corp.intern")))...))
							pa3 := tlv(0x30, append(tlv(0x04, []byte("objectSid")), tlv(0x31, tlv(0x04, sid))...))
							attrs := append(append(pa1, pa2...), pa3...)
							entry := tlv(0x30, append(idB, tlv(0x64, append(tlv(0x04, []byte("CN=Alice,DC=corp,DC=intern")), tlv(0x30, attrs)...))...))
							_, _ = c.Write(append(entry, done...))
						} else {
							_, _ = c.Write(done)
						}
					}
				}
			}(conn)
		}
	}()
	_ = repo.SaveSSOConfig(super, &store.SSOProviderConfig{
		ADEnabled:         true,
		ADLDAPSHostPort:   lnLDAPS.Addr().String(),
		ADDomainSuffix:    "corp.intern",
		ADInsecureSkipTLS: true,
	})
	_ = repo.SaveADEnrollmentConfig(super, &store.ADEnrollmentConfig{
		TenantID:              ten.ID,
		IssuingCAID:           subCA.ID,
		AllowComputerTemplate: true,
		AllowDCTemplate:       true,
		AllowUserTemplate:     true,
		EmbedSIDExtension:     true,
		ValidityDays:          365,
		ProvisionerUser:       "autocert-gpo",
		ProvisionerPassHash:   pwHash,
	})
	spoofCSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "Administrator"},
		DNSNames:       []string{"dc01.corp.intern"},
		EmailAddresses: []string{"admin@corp.intern"},
	}, key)
	spoofCSRB64 := base64.StdEncoding.EncodeToString(spoofCSR)

	for _, escTpl := range []string{"AutoCert-Computer", "AutoCert-DomainController"} {
		body := `<s:Envelope><s:Body><RequestSecurityToken><BinarySecurityToken>` + spoofCSRB64 + `</BinarySecurityToken><CertificateTemplate>` + escTpl + `</CertificateTemplate></RequestSecurityToken></s:Body></s:Envelope>`
		req := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(body))
		req.SetBasicAuth("alice@corp.intern", "UserSecret#2026!")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-provisioner must be blocked from %s (ESC1), got %d", escTpl, rec.Code)
		}
	}

	// Strict ad_user enrollment ignores spoofed CN/SANs and uses authenticated user identity
	prevIDs := map[string]bool{}
	for _, c := range repo.ListCertificates(tScope) {
		prevIDs[c.ID] = true
	}
	userBody := `<s:Envelope><s:Body><RequestSecurityToken><BinarySecurityToken>` + spoofCSRB64 + `</BinarySecurityToken><CertificateTemplate>AutoCert-User</CertificateTemplate></RequestSecurityToken></s:Body></s:Envelope>`
	reqUser := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(userBody))
	reqUser.SetBasicAuth("alice@corp.intern", "UserSecret#2026!")
	recUser := httptest.NewRecorder()
	h.ServeHTTP(recUser, reqUser)
	if recUser.Code != http.StatusOK {
		t.Fatalf("non-provisioner ad_user enroll failed: %d %s", recUser.Code, recUser.Body.String())
	}
	var issuedUserCert *store.Certificate
	for _, c := range repo.ListCertificates(tScope) {
		if !prevIDs[c.ID] {
			issuedUserCert = c
			break
		}
	}
	if issuedUserCert == nil {
		t.Fatal("expected newly issued certificate for alice@corp.intern")
	}
	parsedUserCert, err := pki.ParseCertPEM(issuedUserCert.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if parsedUserCert.Subject.CommonName != "alice@corp.intern" || len(parsedUserCert.DNSNames) > 0 || len(parsedUserCert.EmailAddresses) != 1 || parsedUserCert.EmailAddresses[0] != "alice@corp.intern" {
		t.Fatalf("strict identity binding violated: CN=%q DNS=%v Email=%v", parsedUserCert.Subject.CommonName, parsedUserCert.DNSNames, parsedUserCert.EmailAddresses)
	}
	entries := auditLog.List(ten.ID, false, 20)
	foundActor := false
	for _, e := range entries {
		if e.Action == "ad.cert_enrolled_wstep" && e.Actor == "wstep:alice@corp.intern" {
			foundActor = true
		}
	}
	if !foundActor {
		t.Fatal("expected ad.cert_enrolled_wstep audit entry with real authenticated actor wstep:alice@corp.intern")
	}
	// 8. Provisioner credential MUST be rejected on AutoCert-User (ESC1 protection) and
	// AD user without verified objectSid MUST fail closed when EmbedSIDExtension is enabled.
	provUserSOAP := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken><wsse:Username>autocert-gpo</wsse:Username><wsse:Password>GpoSecret#2026</wsse:Password></wsse:UsernameToken></wsse:Security></s:Header><s:Body><RequestSecurityToken><BinarySecurityToken>` + csrB64 + `</BinarySecurityToken><CertificateTemplate>AutoCert-User</CertificateTemplate><ObjectSID>S-1-5-21-1001-2002-3003-500</ObjectSID><UserPrincipalName>Administrator@corp.intern</UserPrincipalName></RequestSecurityToken></s:Body></s:Envelope>`
	reqProvUser := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(provUserSOAP))
	recProvUser := httptest.NewRecorder()
	h.ServeHTTP(recProvUser, reqProvUser)
	if recProvUser.Code != http.StatusForbidden {
		t.Fatalf("provisioner must be rejected on AutoCert-User (ESC1), got %d (%s)", recProvUser.Code, recProvUser.Body.String())
	}

	reqNoSid := httptest.NewRequest(http.MethodPost, "/ADPolicyProvider_CES_UsernamePassword/service.svc/CES", strings.NewReader(userBody))
	reqNoSid.SetBasicAuth("nosid@corp.intern", "UserSecret#2026!")
	recNoSid := httptest.NewRecorder()
	h.ServeHTTP(recNoSid, reqNoSid)
	if recNoSid.Code != http.StatusForbidden {
		t.Fatalf("AD user without verified objectSid must fail closed when EmbedSIDExtension=true, got %d (%s)", recNoSid.Code, recNoSid.Body.String())
	}
}
