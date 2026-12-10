package scheduler

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCertLifecycle(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewEnvelopeVault(kek)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, err := repo.CreateTenant(super, "tt", "T", "t@example.com")
	if err != nil {
		t.Fatal(err)
	}
	engine := pki.NewEngine(repo, vault, "http://crl.test:8080")
	root, err := engine.CreateRootCA(super, tenant.ID, "rr", "R", "T", "ECDSA-P256", "RootPass#2026-long", 5)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := engine.CreateIssuingSubCAFromRoot(super, tenant.ID, root.ID, "RootPass#2026-long", "ss", "S", "T", "ECDSA-P256", 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(repo, engine, nil, nil, nil, monitor.NewAlertDispatcher(repo), audit.NewLogger("", ""), time.Minute)

	// Due internal certificate (status "issued", as issued) with a note.
	cert, err := engine.IssueCertificateWithOptions(super, tenant.ID, sub.ID, pki.IssueCertOptions{
		Name: "web", Profile: "tls_server", CommonName: "web.t.test", SANDNS: []string{"web.t.test"}, SANEmails: []string{"a@t.test"},
		Owner: "ops", Notes: "n", KeyAlgorithm: "ECDSA-P256", ValidityDays: 90,
	})
	if err != nil {
		t.Fatal(err)
	}
	cert.NotBefore, cert.NotAfter = time.Now().Add(-85*24*time.Hour), time.Now().Add(5*24*time.Hour)
	_ = repo.SaveCertificate(super, cert)

	// Imported certificate shortly before expiry: cannot be renewed → expiry alert.
	imported := &store.Certificate{TenantID: tenant.ID, Name: "imp", SourceType: "imported", CommonName: "imp.t.test", Status: "issued",
		NotBefore: time.Now().Add(-300 * 24 * time.Hour), NotAfter: time.Now().Add(2 * 24 * time.Hour)}
	_ = repo.SaveCertificate(super, imported)

	// Replaced with a due revocation.
	days := 0
	replaced, err := engine.IssueCertificate(super, tenant.ID, sub.ID, "old", "tls_server", "old.t.test", nil, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenewCertificate(context.Background(), super, replaced.ID, &days); err != nil {
		t.Fatalf("RenewCertificate: %v", err)
	}
	if old, _ := repo.GetCertificate(super, replaced.ID); old.Status != "revoked" || old.RevocationReason != revocationSuperseded || old.RenewedByID == "" {
		t.Fatalf("ersetztes Zertifikat nicht sofort gesperrt: %+v", old)
	}

	if n, _ := svc.runCertLifecycle(context.Background(), super); n != 1 {
		t.Fatalf("erwartete 1 Erneuerung, bekam %d", n)
	}
	old, _ := repo.GetCertificate(super, cert.ID)
	if old.Status != "renewed" || old.RenewedByID == "" || old.RevokeAt != nil {
		t.Fatalf("altes Zertifikat: %+v", old)
	}
	next, _ := repo.GetCertificate(super, old.RenewedByID)
	if next.CommonName != "web.t.test" || next.Owner != "ops" || next.Notes != "n" || len(next.SANEmails) != 1 || next.Status != "issued" {
		t.Fatalf("Werte nicht übernommen: %+v", next)
	}
	if d := next.NotAfter.Sub(next.NotBefore); d < 89*24*time.Hour || d > 91*24*time.Hour {
		t.Fatalf("Laufzeit nicht übernommen: %v", d)
	}

	open := map[string]string{}
	for _, inc := range repo.ListIncidents(super) {
		if inc.State != "resolved" {
			open[inc.DedupKey] = inc.Severity
		}
	}
	if open["cert-expiry-"+imported.ID] != "critical" || len(open) != 1 {
		t.Fatalf("erwartete genau den Ablaufalarm des importierten Zertifikats: %v", open)
	}

	// A second cycle renews nothing more and creates no new alerts.
	if n, _ := svc.runCertLifecycle(context.Background(), super); n != 0 {
		t.Fatalf("zweiter Zyklus erneuerte %d", n)
	}
	if got := len(repo.ListIncidents(super)); got != 1 {
		t.Fatalf("Vorfälle nach zweitem Zyklus: %d", got)
	}

	// Agent mTLS client certificates must never be renewed/revoked by the generic leaf scheduler.
	agentCert := &store.Certificate{
		TenantID: tenant.ID, IssuingCAID: sub.ID, Name: "Agent mTLS: relay-1",
		SourceType: "internal_ca", ManagedBy: "agent_mtls",
		PrivateKeySealed: cert.PrivateKeySealed,
	}
	if Renewable(agentCert) {
		t.Fatal("expected Renewable(agent_mtls) to be false")
	}
	legacyAgentCert := &store.Certificate{
		TenantID: tenant.ID, IssuingCAID: sub.ID, Name: "Agent mTLS: legacy-relay",
		SourceType: "internal_ca", PrivateKeySealed: cert.PrivateKeySealed,
	}
	if Renewable(legacyAgentCert) {
		t.Fatal("expected Renewable(legacy Agent mTLS prefix) to be false")
	}
}
