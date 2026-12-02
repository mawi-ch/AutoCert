package pki_test

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/acmeserver"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestTwoTierPKIIssuanceRevocationCRLandOCSP(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, err := acrypto.NewEnvelopeVault(kek)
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

	// 1. Eigene Root-CA mit Passphrase erstellen (bleibt locked_offline)
	rootCA, err := engine.CreateRootCA(tScope, tenant.ID, "alpha-root", "Alpha Root CA G1", "Kunde Alpha AG", "ECDSA-P384", "RootOfflinePass#2026!", 15)
	if err != nil {
		t.Fatalf("CreateRootCA fehlgeschlagen: %v", err)
	}
	if rootCA.Status != "locked_offline" {
		t.Fatalf("Root-CA muss im Status locked_offline sein, erhalten: %s", rootCA.Status)
	}

	// 2. Issuing Sub-CA aus Root-CA ableiten
	subCA, err := engine.CreateIssuingSubCAFromRoot(tScope, tenant.ID, rootCA.ID, "RootOfflinePass#2026!", "alpha-subca", "Alpha Issuing CA 01", "Kunde Alpha AG", "ECDSA-P256", 5, []string{"alpha.intern"})
	if err != nil {
		t.Fatalf("CreateIssuingSubCAFromRoot fehlgeschlagen: %v", err)
	}

	// 3. Domain-Controller LDAPS/KDC Zertifikat ausstellen & Kette prüfen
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

	// 4. Zertifikat widerrufen und RFC-5280 CRL (DER, PEM, JSON, CSV) + OCSP prüfen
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

	// OCSP-Anfrage testen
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

	ocspResp, err := revSvc.HandleOCSPRequest(subCA.Slug, reqDER)
	if err != nil || len(ocspResp) == 0 {
		t.Fatalf("OCSP-Responder fehlgeschlagen: %v", err)
	}

	// EAB-Domain-Policy prüfen
	if !acmeserver.MatchesDomainPolicy("nas01.app.alpha.intern", []string{"*.app.alpha.intern"}) {
		t.Fatal("Wildcard-EAB-Policy nicht erkannt")
	}
	if acmeserver.MatchesDomainPolicy("dc01.alpha.intern", []string{"*.app.alpha.intern"}) {
		t.Fatal("nicht erlaubte Domain fälschlich akzeptiert")
	}

	// 5. PKCS#12 (.pfx) Export & Re-Import Roundtrip prüfen (0.4.0-alpha)
	srvCert, err := engine.IssueCertificate(tScope, tenant.ID, subCA.ID, "Web Portal", "tls_server", "portal.alpha.intern", []string{"portal.alpha.intern"}, nil, "ECDSA-P256", 90)
	if err != nil {
		t.Fatalf("IssueCertificate für PFX-Test fehlgeschlagen: %v", err)
	}
	privPEM, err := vault.OpenTenantSecret(tenant.ID, tenant.WrappedDEK, "cert_key", srvCert.ID, srvCert.PrivateKeySealed)
	if err != nil {
		t.Fatal(err)
	}
	pfxBytes, err := pki.ExportPKCS12(srvCert.CertPEM, srvCert.ChainPEM, string(privPEM), "SwissPfx#2026")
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

func TestResolveCRLAndOCSPURLs(t *testing.T) {
	ca := &store.CertificateAuthority{
		Slug:          "issuing-01",
		CustomCRLURLs: []string{"http://ca-custom.intern/issuing-01.crl", "http://pki1.intern:8080/crl/issuing-01.crl"},
	}
	crlURLs, ocspURLs := pki.ResolveCRLAndOCSPURLs("http://pki1.intern:8080/, http://pki2.intern:8080", ca)
	if len(crlURLs) != 3 {
		t.Fatalf("erwartete 3 deduplizierte CRL URLs, erhalten: %v", crlURLs)
	}
	if len(ocspURLs) != 2 {
		t.Fatalf("erwartete 2 OCSP URLs, erhalten: %v", ocspURLs)
	}
	if crlURLs[0] != "http://ca-custom.intern/issuing-01.crl" {
		t.Fatalf("CustomCRLURL fehlt oder falsche Reihenfolge: %v", crlURLs)
	}
}
