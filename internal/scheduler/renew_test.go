package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/deploy"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/pki"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestCertLifecycle(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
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

type flakyConnector struct{ fail bool }

func (c *flakyConnector) Type() string                         { return "flaky" }
func (c *flakyConnector) ValidateConfig(json.RawMessage) error { return nil }
func (c *flakyConnector) Deploy(context.Context, deploy.CertBundle, json.RawMessage, json.RawMessage) (*deploy.DeployResult, error) {
	if c.fail {
		return nil, errors.New("target unreachable")
	}
	return &deploy.DeployResult{ObjectName: "ok"}, nil
}

func TestReconcileDeploymentsRetriesWithBackoff(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, _ := repo.CreateTenant(super, "tt", "T", "t@example.com")
	engine := pki.NewEngine(repo, vault, "http://crl.test:8080")
	root, _ := engine.CreateRootCA(super, tenant.ID, "rr", "R", "T", "ECDSA-P256", "RootPass#2026-long", 5)
	sub, _ := engine.CreateIssuingSubCAFromRoot(super, tenant.ID, root.ID, "RootPass#2026-long", "ss", "S", "T", "ECDSA-P256", 2, nil)
	certA, _ := engine.IssueCertificate(super, tenant.ID, sub.ID, "a", "tls_server", "a.t.test", nil, nil, "ECDSA-P256", 30)
	certB, err := engine.IssueCertificate(super, tenant.ID, sub.ID, "b", "tls_server", "b.t.test", nil, nil, "ECDSA-P256", 30)
	if err != nil {
		t.Fatal(err)
	}
	conn := &flakyConnector{}
	dep := deploy.NewEngine(repo, vault, audit.NewLogger("", ""))
	dep.Register(conn)
	svc := NewService(repo, engine, nil, nil, dep, monitor.NewAlertDispatcher(repo), audit.NewLogger("", ""), time.Minute)
	ctx := context.Background()

	never := &store.Target{TenantID: tenant.ID, Name: "never", ConnectorType: "flaky", ExecutionMode: "direct", AssignedCertID: certA.ID, Enabled: true}
	tg := &store.Target{TenantID: tenant.ID, Name: "web", ConnectorType: "flaky", ExecutionMode: "direct", AssignedCertID: certA.ID, Enabled: true}
	_ = repo.SaveTarget(super, never)
	_ = repo.SaveTarget(super, tg)
	if _, err := dep.DeployToTarget(ctx, super, tg.ID); err != nil {
		t.Fatal(err)
	}

	// New assignment, first rollout fails: one failure, then backoff holds further attempts.
	got, _ := repo.GetTarget(super, tg.ID)
	got.AssignedCertID = certB.ID
	_ = repo.SaveTarget(super, got)
	conn.fail = true
	svc.reconcileDeployments(ctx, super)
	svc.reconcileDeployments(ctx, super)
	got, _ = repo.GetTarget(super, tg.ID)
	if got.DeployFailCount != 1 || got.DeployedCertID != certA.ID {
		t.Fatalf("expected one failed attempt within the backoff, got %d (deployed %s)", got.DeployFailCount, got.DeployedCertID)
	}

	// Backoff elapsed: the retry installs the assigned certificate.
	past := time.Now().Add(-time.Hour)
	got.LastDeployedAt = &past
	_ = repo.SaveTarget(super, got)
	conn.fail = false
	svc.reconcileDeployments(ctx, super)
	got, _ = repo.GetTarget(super, tg.ID)
	if got.DeployedCertID != certB.ID || got.DeployedThumbprint != certB.ThumbprintSHA1 || got.DeployFailCount != 0 {
		t.Fatalf("retry did not roll out the assigned certificate: %+v", got)
	}
	if n, _ := repo.GetTarget(super, never.ID); n.LastDeployedAt != nil {
		t.Fatal("a target that was never deployed must be left to the operator")
	}
	events, _ := repo.ListCertEvents(ctx, super, certB.ID, 0)
	if len(events) != 2 || events[0].Code != "deployed" || events[1].Code != "deploy_failed" || events[1].Args["target"] != "web" {
		t.Fatalf("timeline of the new certificate must show the failed and the successful rollout: %+v", events)
	}
}

func TestCertLifecycleRenewsInParallel(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, _ := repo.CreateTenant(super, "tt", "T", "t@example.com")
	engine := pki.NewEngine(repo, vault, "http://crl.test:8080")
	root, _ := engine.CreateRootCA(super, tenant.ID, "rr", "R", "T", "ECDSA-P256", "RootPass#2026-long", 5)
	sub, _ := engine.CreateIssuingSubCAFromRoot(super, tenant.ID, root.ID, "RootPass#2026-long", "ss", "S", "T", "ECDSA-P256", 2, nil)
	svc := NewService(repo, engine, nil, nil, nil, monitor.NewAlertDispatcher(repo), audit.NewLogger("", ""), time.Minute)

	const n = 2*maxParallelRenewals + 1
	for i := 0; i < n; i++ {
		c, err := engine.IssueCertificate(super, tenant.ID, sub.ID, "c", "tls_server", "c"+strconv.Itoa(i)+".t.test", nil, nil, "ECDSA-P256", 30)
		if err != nil {
			t.Fatal(err)
		}
		c.NotBefore, c.NotAfter = time.Now().Add(-29*24*time.Hour), time.Now().Add(24*time.Hour)
		_ = repo.SaveCertificate(super, c)
	}
	if got, _ := svc.runCertLifecycle(context.Background(), super); got != n {
		t.Fatalf("expected %d renewals in one cycle, got %d", n, got)
	}
}

func TestIssuerFallbackAfterRepeatedFailures(t *testing.T) {
	kek := make([]byte, acrypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	super := store.AccessScope{IsSuperAdmin: true, Actor: "test"}
	tenant, _ := repo.CreateTenant(super, "ta", "A", "a@example.com")
	other, _ := repo.CreateTenant(super, "tb", "B", "b@example.com")
	primary := &store.ACMEAccount{TenantID: tenant.ID, Name: "LE"}
	fallback := &store.ACMEAccount{TenantID: tenant.ID, Name: "ZeroSSL"}
	foreign := &store.ACMEAccount{TenantID: other.ID, Name: "foreign"}
	for _, a := range []*store.ACMEAccount{primary, fallback, foreign} {
		if err := repo.SaveACMEAccount(super, a); err != nil {
			t.Fatal(err)
		}
	}
	c := &store.Certificate{TenantID: tenant.ID, Name: "w", SourceType: "public_acme", CommonName: "w.example.com",
		ACMEAccountID: primary.ID, Status: "issued", NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	if err := repo.SaveCertificate(super, c); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{primary.ID, foreign.ID, "missing"} {
		if _, err := repo.UpdateCertificateMetadata(super, c.ID, "", "", nil, &bad); err == nil {
			t.Fatalf("fallback %q must be rejected", bad)
		}
	}
	if _, err := repo.UpdateCertificateMetadata(super, c.ID, "", "", nil, &fallback.ID); err != nil {
		t.Fatal(err)
	}
	c, _ = repo.GetCertificate(super, c.ID)
	c.RenewalFailCount = fallbackAfterFailures - 1
	if issuerFallback(repo, super, c) != nil {
		t.Fatal("fallback must wait for repeated failures")
	}
	c.RenewalFailCount = fallbackAfterFailures
	if got := issuerFallback(repo, super, c); got == nil || got.ID != fallback.ID {
		t.Fatalf("expected the fallback account, got %+v", got)
	}
}
