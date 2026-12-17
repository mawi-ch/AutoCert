package pki_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestTwoTierPKIIssuanceRevocationCRLandOCSP(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, err := acrypto.NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := store.NewRepository(vault, "")
	if err != nil {
		t.Fatal(err)
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, err := repo.CreateTenant(super, "kunde-alpha", "Kunde Alpha AG", "pki@alpha.ch")
	if err != nil {
		t.Fatal(err)
	}
	tScope := store.AccessScope{TenantID: tenant.ID, Actor: "admin@alpha.ch"}

	engine := pki.NewEngine(repo, vault, "http://crl.alpha.intern:8080")

	// 1. Create an own root CA with a passphrase (stays locked_offline)
	rootCA, err := engine.CreateRootCA(tScope, tenant.ID, "alpha-root", "Alpha Root CA G1", "Kunde Alpha AG", "ECDSA-P384", "RootOfflinePass#2026!", 15)
	if err != nil {
		t.Fatalf("CreateRootCA fehlgeschlagen: %v", err)
	}
	if rootCA.Status != "locked_offline" {
		t.Fatalf("Root-CA muss im Status locked_offline sein, erhalten: %s", rootCA.Status)
	}

	// 2. Derive an issuing sub-CA from the root CA
	subCA, err := engine.CreateIssuingSubCAFromRoot(tScope, tenant.ID, rootCA.ID, "RootOfflinePass#2026!", "alpha-subca", "Alpha Issuing CA 01", "Kunde Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"})
	if err != nil {
		t.Fatalf("CreateIssuingSubCAFromRoot fehlgeschlagen: %v", err)
	}

	// 3. Issue a domain controller LDAPS/KDC certificate & check the chain
	dcCert, err := engine.IssueCertificate(tScope, tenant.ID, subCA.ID, "DC01 LDAPS", "domain_controller", "dc01.alpha.intern", []string{"dc01.alpha.intern"}, []string{"10.0.1.10"}, "ECDSA-P256", 90)
	if err != nil {
		t.Fatalf("IssueCertificate fehlgeschlagen: %v", err)
	}

	leaf, err := pki.ParseCertPEM(dcCert.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	subX509, _ := pki.ParseCertPEM(subCA.CertPEM)
	rootX509, _ := pki.ParseCertPEM(rootCA.CertPEM)

	roots := x509.NewCertPool()
	roots.AddCert(rootX509)
	inters := x509.NewCertPool()
	inters.AddCert(subX509)
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       "dc01.alpha.intern",
		Roots:         roots,
		Intermediates: inters,
	}); err != nil {
		t.Fatalf("X.509 Chain-Verifikation fehlgeschlagen: %v", err)
	}

	// 4. Revoke the certificate and check the RFC 5280 CRL (DER, PEM, JSON, CSV) + OCSP
	if _, err := engine.RevokeCertificate(tScope, dcCert.ID, 1); err != nil {
		t.Fatal(err)
	}
	revSvc := revocation.NewService(repo, engine)
	crlBundle, err := revSvc.GenerateCRL(subCA.Slug)
	if err != nil {
		t.Fatalf("GenerateCRL fehlgeschlagen: %v", err)
	}

	parsedCRL, err := x509.ParseRevocationList(crlBundle.DER)
	if err != nil {
		t.Fatalf("ParseRevocationList DER fehlgeschlagen: %v", err)
	}
	if err := parsedCRL.CheckSignatureFrom(subX509); err != nil {
		t.Fatalf("CRL-Signatur ungültig: %v", err)
	}
	if len(parsedCRL.RevokedCertificateEntries) != 1 {
		t.Fatalf("erwartet 1 widerrufenes Zertifikat in CRL, gefunden: %d", len(parsedCRL.RevokedCertificateEntries))
	}

	// test an OCSP request
	ocspReq := struct {
		TBSRequest struct {
			RequestList []struct {
				ReqCert struct {
					HashAlgorithm  pkix.AlgorithmIdentifier
					IssuerNameHash []byte
					IssuerKeyHash  []byte
					SerialNumber   *big.Int
				}
			}
		}
	}{}
	reqItem := struct {
		ReqCert struct {
			HashAlgorithm  pkix.AlgorithmIdentifier
			IssuerNameHash []byte
			IssuerKeyHash  []byte
			SerialNumber   *big.Int
		}
	}{}
	reqItem.ReqCert.HashAlgorithm = pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}}
	reqItem.ReqCert.SerialNumber = leaf.SerialNumber
	ocspReq.TBSRequest.RequestList = append(ocspReq.TBSRequest.RequestList, reqItem)
	reqDER, mErr := asn1.Marshal(ocspReq)
	if mErr != nil {
		t.Fatalf("asn1.Marshal OCSP request fehlgeschlagen: %v", mErr)
	}

	ocspResp, err := revSvc.HandleOCSPRequestWithMeta(subCA.Slug, reqDER)
	if err != nil || len(ocspResp.DER) == 0 {
		t.Fatalf("OCSP-Responder fehlgeschlagen: %v", err)
	}

	// check the EAB domain policy
	if !acmeserver.MatchesDomainPolicy("nas01.app.alpha.intern", []string{"*.app.alpha.intern"}) {
		t.Fatal("Wildcard-EAB-Policy nicht erkannt")
	}
	if acmeserver.MatchesDomainPolicy("dc01.alpha.intern", []string{"*.app.alpha.intern"}) {
		t.Fatal("nicht erlaubte Domain fälschlich akzeptiert")
	}

	// 5. Check the PKCS#12 (.pfx) export & re-import roundtrip (0.4.0-alpha)
	srvCert, err := engine.IssueCertificate(tScope, tenant.ID, subCA.ID, "Web Portal", "tls_server", "portal.alpha.intern", []string{"portal.alpha.intern"}, nil, "ECDSA-P256", 90)
	if err != nil {
		t.Fatalf("IssueCertificate für PFX-Test fehlgeschlagen: %v", err)
	}
	privPEM, err := vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "cert_key", srvCert.ID, srvCert.PrivateKeySealed)
	if err != nil {
		t.Fatal(err)
	}
	pfxBytes, err := pki.ExportPKCS12WithOptions(srvCert.CertPEM, srvCert.ChainPEM, string(privPEM), "SwissPfx#2026", false)
	if err != nil || len(pfxBytes) == 0 {
		t.Fatalf("ExportPKCS12 fehlgeschlagen: %v", err)
	}
	reimported, err := engine.ImportCertificate(tScope, tenant.ID, "Reimported PFX", pfxBytes, "SwissPfx#2026", "", "", "")
	if err != nil {
		t.Fatalf("ImportCertificate (PFX) fehlgeschlagen: %v", err)
	}
	if reimported.ThumbprintSHA256 != srvCert.ThumbprintSHA256 || reimported.PrivateKeySealed == nil {
		t.Fatalf("PFX-Roundtrip Thumbprint oder PrivateKey stimmt nicht überein")
	}
}

func TestResolveRevocationURLs(t *testing.T) {
	ca := &store.CertificateAuthority{Slug: "issuing-01"}
	crl, ocsp, aia := pki.ResolveRevocationURLs("http://pki1.intern:8080/, http://pki2.intern:8080", ca)
	if len(crl) != 2 || len(ocsp) != 2 || aia[1] != "http://pki2.intern:8080/ca/issuing-01.crt" {
		t.Fatalf("Standard aus Basis-URLs falsch: %v %v %v", crl, ocsp, aia)
	}
	// Own URLs replace the default per list; empty lists keep it.
	ca.CustomCRLURLs = []string{"ldap:///CN=issuing-01,CN=CDP"}
	ca.CustomAIAURLs = []string{"http://aia.intern/issuing-01.crt"}
	crl, ocsp, aia = pki.ResolveRevocationURLs("http://pki1.intern:8080", ca)
	if len(crl) != 1 || crl[0] != ca.CustomCRLURLs[0] || aia[0] != ca.CustomAIAURLs[0] || ocsp[0] != "http://pki1.intern:8080/ocsp/issuing-01" {
		t.Fatalf("Ersetzen falsch: %v %v %v", crl, ocsp, aia)
	}
}

// KeyEncipherment only for RSA, code signing without SAN and only with DigitalSignature, serial number positive.
func TestKeyUsagePerAlgorithmAndCodeSigning(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	tenant, err := repo.CreateTenant(store.AccessScope{IsSuperAdmin: true}, "ku-test", "KU", "ku@test.ch")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: tenant.ID, Actor: "t"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")
	root, err := engine.CreateRootCA(scope, tenant.ID, "ku-root", "KU Root", "KU", "ECDSA-P256", "RootOfflinePass#2026!", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, tenant.ID, root.ID, "RootOfflinePass#2026!", "ku-sub", "KU Sub", "KU", "ECDSA-P256", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(profile, cn, alg string) *x509.Certificate {
		c, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, cn, profile, cn, nil, nil, alg, 30)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := pki.ParseCertPEM(c.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		if leaf.SerialNumber.Sign() <= 0 || len(leaf.SerialNumber.Bytes()) > 20 {
			t.Errorf("%s: Seriennummer %x ausserhalb von 1..2^159-1", cn, leaf.SerialNumber)
		}
		return leaf
	}
	if ku := issue("tls_server", "ec.test", "ECDSA-P256").KeyUsage; ku != x509.KeyUsageDigitalSignature {
		t.Errorf("ECDSA: KeyUsage %b, erwartet nur DigitalSignature", ku)
	}
	if ku := issue("tls_server", "rsa.test", "RSA-2048").KeyUsage; ku != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("RSA: KeyUsage %b, erwartet DigitalSignature|KeyEncipherment", ku)
	}
	cs := issue("code_signing", "KU IT Publisher", "RSA-2048")
	if cs.KeyUsage != x509.KeyUsageDigitalSignature || len(cs.ExtKeyUsage) != 1 || cs.ExtKeyUsage[0] != x509.ExtKeyUsageCodeSigning || len(cs.DNSNames) != 0 {
		t.Errorf("Code-Signing: KU %b, EKU %v, SAN %v", cs.KeyUsage, cs.ExtKeyUsage, cs.DNSNames)
	}
}

func TestActivateExternalSubCAValidation(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	tenant, _ := repo.CreateTenant(store.AccessScope{IsSuperAdmin: true}, "ext-ca", "Ext CA", "pki@test.ch")
	scope := store.AccessScope{TenantID: tenant.ID, IsSuperAdmin: true, Actor: "test"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")

	root, err := engine.CreateRootCA(scope, tenant.ID, "ext-root", "Ext Root", "Ext", "ECDSA-P256", "RootOfflinePass#2026!", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, tenant.ID, root.ID, "RootOfflinePass#2026!", "int-sub", "Int Sub", "Ext", "ECDSA-P256", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	ext, err := engine.CreateExternalSubCACSR(scope, tenant.ID, "ext-sub", "Ext Sub", "Ext", "ECDSA-P256")
	if err != nil {
		t.Fatal(err)
	}

	// Wrong CA type must fail
	if _, err := engine.ActivateExternalSubCA(scope, root.ID, root.CertPEM, ""); err == nil {
		t.Fatal("expected root CA activation as external sub-CA to fail")
	}

	// Valid CA cert belonging to a different keypair must fail key_cert_mismatch
	if _, err := engine.ActivateExternalSubCA(scope, ext.ID, sub.CertPEM, ""); err == nil {
		t.Fatal("expected mismatched sub-CA certificate public key to fail")
	}

	// Sign external CSR with an external test root CA & verify matching activation succeeds
	extRootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	extRootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "External Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	extRootDER, err := x509.CreateCertificate(rand.Reader, extRootTmpl, extRootTmpl, &extRootKey.PublicKey, extRootKey)
	if err != nil {
		t.Fatal(err)
	}
	extRootCert, err := x509.ParseCertificate(extRootDER)
	if err != nil {
		t.Fatal(err)
	}
	csrBlock, _ := pem.Decode([]byte(ext.CSRPEM))
	csr, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(999),
		Subject:               csr.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, extRootCert, csr.PublicKey, extRootKey)
	if err != nil {
		t.Fatal(err)
	}
	extRootPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: extRootDER}))
	extCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	activated, err := engine.ActivateExternalSubCA(scope, ext.ID, extCertPEM, extCertPEM+extRootPEM)
	if err != nil || activated.Status != "active" {
		t.Fatalf("expected matching external sub-CA cert activation to succeed, got err=%v", err)
	}
}

func TestBuildNTSecurityExtensionAndADUPN(t *testing.T) {
	sid := "S-1-5-21-100-200-300-1001"
	ext, err := pki.BuildNTSecurityExtension(sid)
	if err != nil {
		t.Fatalf("BuildNTSecurityExtension: %v", err)
	}
	// Exact KB5014754 DER layout: SEQUENCE { [0] IMPLICIT OtherName { OID, [0] EXPLICIT OCTET STRING } }
	var outerSeq asn1.RawValue
	if rest, err := asn1.Unmarshal(ext.Value, &outerSeq); err != nil || len(rest) != 0 {
		t.Fatalf("outer SEQUENCE parse failed: err=%v rest=%d", err, len(rest))
	}
	if outerSeq.Tag != asn1.TagSequence {
		t.Fatalf("expected outer SEQUENCE, got tag %d", outerSeq.Tag)
	}
	var otherName asn1.RawValue
	if rest, err := asn1.Unmarshal(outerSeq.Bytes, &otherName); err != nil || len(rest) != 0 {
		t.Fatalf("OtherName parse failed: %v", err)
	}
	if otherName.Class != asn1.ClassContextSpecific || otherName.Tag != 0 || !otherName.IsCompound {
		t.Fatalf("expected [0] IMPLICIT OtherName, got class=%d tag=%d compound=%v", otherName.Class, otherName.Tag, otherName.IsCompound)
	}
	// Inside OtherName must start directly with OID 1.3.6.1.4.1.311.25.2.1 (not another SEQUENCE/tag:0 wrapper)
	var typeID asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(otherName.Bytes, &typeID)
	if err != nil || !typeID.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}) {
		t.Fatalf("expected direct OID inside OtherName, got %v err=%v", typeID, err)
	}
	var exp0 asn1.RawValue
	if _, err := asn1.Unmarshal(rest, &exp0); err != nil || exp0.Class != asn1.ClassContextSpecific || exp0.Tag != 0 {
		t.Fatalf("expected [0] EXPLICIT SID value, got %+v err=%v", exp0, err)
	}
	var gotSID []byte
	if _, err := asn1.Unmarshal(exp0.Bytes, &gotSID); err != nil || string(gotSID) != sid {
		t.Fatalf("expected OCTET STRING %q, got %q err=%v", sid, string(gotSID), err)
	}
}

func TestSubCAConstraintsRevocationExternalCSRAndEd25519(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	tenant, _ := repo.CreateTenant(store.AccessScope{IsSuperAdmin: true}, "sub-cons", "Cons AG", "pki@cons.ch")
	scope := store.AccessScope{TenantID: tenant.ID, IsSuperAdmin: true, Actor: "test"}
	engine := pki.NewEngine(repo, vault, "http://crl.test")

	root, err := engine.CreateRootCA(scope, tenant.ID, "cons-root", "Cons Root", "Cons", "ECDSA-P384", "RootOfflinePass#2026!", 10)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAWithOptions(scope, tenant.ID, root.ID, "RootOfflinePass#2026!", "cons-sub", "Cons Sub", "Cons", "ECDSA-P256", 5,
		[]string{"corp.intern"},
		pki.CASubjectOptions{
			Purpose:             "tls_server",
			ExcludedDomains:     []string{"forbidden.corp.intern"},
			PermittedIPRanges:   []string{"10.0.0.0/8"},
			ExcludedIPRanges:    []string{"10.255.0.0/16"},
			MaxLeafValidityDays: 180,
		})
	if err != nil {
		t.Fatal(err)
	}

	// Purpose mismatch (code_signing on tls_server sub-CA) must fail
	if _, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "cs", "code_signing", "Signer", nil, nil, "ECDSA-P256", 30); err == nil {
		t.Fatal("expected code_signing on tls_server sub-CA to fail")
	}
	// MaxLeafValidityDays exceeded
	if _, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "long", "tls_server", "a.corp.intern", []string{"a.corp.intern"}, nil, "ECDSA-P256", 200); err == nil {
		t.Fatal("expected validity > MaxLeafValidityDays to fail")
	}
	// Excluded DNS domain, disallowed public IP, excluded IP must all fail pre-issuance check
	if _, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "exdns", "tls_server", "forbidden.corp.intern", []string{"forbidden.corp.intern"}, nil, "ECDSA-P256", 30); err == nil {
		t.Fatal("expected excluded DNS domain to fail")
	}
	if _, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "pubip", "tls_server", "1.1.1.1", nil, []string{"1.1.1.1"}, "ECDSA-P256", 30); err == nil {
		t.Fatal("expected IP outside PermittedIPRanges to fail")
	}
	if _, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "exip", "tls_server", "10.255.1.1", nil, []string{"10.255.1.1"}, "ECDSA-P256", 30); err == nil {
		t.Fatal("expected IP inside ExcludedIPRanges to fail")
	}

	// Ed25519 issuance + PEM re-import roundtrip + SignExternalCSR
	edCert, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "ed", "tls_server", "10.1.2.3", nil, nil, "Ed25519", 90)
	if err != nil {
		t.Fatalf("Ed25519 issuance with IP CN failed: %v", err)
	}
	parsedEd, _ := pki.ParseCertPEM(edCert.CertPEM)
	if len(parsedEd.IPAddresses) != 1 || parsedEd.IPAddresses[0].String() != "10.1.2.3" || len(parsedEd.DNSNames) != 0 {
		t.Fatalf("expected IP CN to populate SAN IPAddresses instead of DNSNames: dns=%v ips=%v", parsedEd.DNSNames, parsedEd.IPAddresses)
	}
	edPriv, _ := vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "cert_key", edCert.ID, edCert.PrivateKeySealed)
	if _, err := engine.ImportCertificate(scope, tenant.ID, "reimport-ed", nil, "", edCert.CertPEM, edCert.ChainPEM, string(edPriv)); err != nil {
		t.Fatalf("Ed25519 PEM import failed: %v", err)
	}
	if _, err := pki.ExportPKCS12WithOptions(edCert.CertPEM, edCert.ChainPEM, string(edPriv), "short", false); err == nil {
		t.Fatal("expected PFX password < 12 chars to fail")
	}

	_, csrPriv, _ := ed25519.GenerateKey(rand.Reader)
	csrDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "web.corp.intern"},
		DNSNames: []string{"web.corp.intern"},
	}, csrPriv)
	csrPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))
	csrCert, err := engine.SignExternalCSR(scope, tenant.ID, sub.ID, "External CSR Web", "tls_server", csrPEM, "ops", "ticket-1", 60)
	if err != nil || csrCert.KeyAlgorithm != "Ed25519" || csrCert.PrivateKeySealed != nil {
		t.Fatalf("SignExternalCSR failed: err=%v cert=%+v", err, csrCert)
	}

	// Revoke Sub-CA and verify Root CRL contains its serial, then RefreshRootCRL increments CRLNumber
	revSub, err := engine.RevokeSubCA(scope, sub.ID, "RootOfflinePass#2026!", 1)
	if err != nil || revSub.Status != "revoked" {
		t.Fatalf("RevokeSubCA failed: err=%v sub=%+v", err, revSub)
	}
	rootUpdated, err := engine.RefreshRootCRL(scope, root.ID, "RootOfflinePass#2026!")
	if err != nil || rootUpdated.CRLNumber < 3 {
		t.Fatalf("RefreshRootCRL failed: err=%v root=%+v", err, rootUpdated)
	}
	crlList, err := x509.ParseRevocationList(rootUpdated.RootCRLDER)
	if err != nil || len(crlList.RevokedCertificateEntries) != 1 {
		t.Fatalf("expected 1 revoked sub-CA entry on root CRL: err=%v entries=%v", err, crlList)
	}
}
