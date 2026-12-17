package pki_test

import (
	"crypto/rand"
	"crypto/x509"
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/revocation"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCRLCacheAndMonotonicCRLNumber(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, err := repo.CreateTenant(super, "kunde-cache", "Kunde Cache", "c@example.ch")
	if err != nil {
		t.Fatal(err)
	}
	scope := store.AccessScope{TenantID: tenant.ID, Actor: "admin"}
	engine := pki.NewEngine(repo, vault, "http://crl.test:8080")

	root, err := engine.CreateRootCA(scope, tenant.ID, "c-root", "Cache Root", "Test", "ECDSA-P256", "RootPass#2026!", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(scope, tenant.ID, root.ID, "RootPass#2026!", "c-sub", "Cache Sub", "Test", "ECDSA-P256", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := engine.IssueCertificate(scope, tenant.ID, sub.ID, "web", "tls_server", "web.test.intern", []string{"web.test.intern"}, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}
	svc := revocation.NewService(repo, engine)

	first, err := svc.GenerateCRL(sub.Slug)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := svc.GenerateCRL(sub.Slug)
	if again != first || again.CRLNumber != first.CRLNumber {
		t.Fatal("the second fetch must come from the cache (no new signature, same CRL number)")
	}

	if _, err := engine.RevokeCertificate(scope, cert.ID, 1); err != nil {
		t.Fatal(err)
	}
	refreshed, err := svc.RefreshCRL(sub.Slug)
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.CRLNumber <= first.CRLNumber {
		t.Fatalf("CRL number must increase strictly: %d -> %d", first.CRLNumber, refreshed.CRLNumber)
	}
	parsed, err := x509.ParseRevocationList(refreshed.DER)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Number.Int64() != refreshed.CRLNumber || len(parsed.RevokedCertificateEntries) != 1 {
		t.Fatalf("CRL must have number %d and 1 entry (has %d / %d)", refreshed.CRLNumber, parsed.Number.Int64(), len(parsed.RevokedCertificateEntries))
	}
	if cur, _ := svc.GenerateCRL(sub.Slug); cur.CRLNumber != refreshed.CRLNumber {
		t.Fatal("after a refresh the fetch must return the new CRL")
	}
}
