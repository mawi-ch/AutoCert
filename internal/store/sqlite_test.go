package store

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/crypto"
)

func TestSQLiteBackendPersistenceAndAudit(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "autocert.db")

	sq, err := NewSQLiteBackend(ctx, dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteBackend: %v", err)
	}
	defer sq.Close()

	kek := make([]byte, 32)
	vault, err := crypto.NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	repo, err := NewRepository(vault, "")
	if err != nil {
		t.Fatalf("repo: %v", err)
	}
	auditLog := audit.NewLogger("", "")
	if err := repo.AttachBackend(ctx, sq, "sqlite", auditLog); err != nil {
		t.Fatalf("AttachBackend: %v", err)
	}
	if repo.StorageBackend() != "sqlite" {
		t.Fatalf("erwartete sqlite backend, bekam %q", repo.StorageBackend())
	}

	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	if _, err := repo.CreateTenant(super, "native-test", "Native Test", "admin@example.com"); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	auditLog.Record("", "test", "127.0.0.1", "tenant.created", "tenant", "native-test", nil)
	repo.SyncAudit()

	// reload from the same SQLite file
	sq2, err := NewSQLiteBackend(ctx, dbPath)
	if err != nil {
		t.Fatalf("NewSQLiteBackend reload: %v", err)
	}
	defer sq2.Close()

	repo2, err := NewRepository(vault, "")
	if err != nil {
		t.Fatalf("repo2: %v", err)
	}
	auditLog2 := audit.NewLogger("", "")
	if err := repo2.AttachBackend(ctx, sq2, "sqlite", auditLog2); err != nil {
		t.Fatalf("AttachBackend reload: %v", err)
	}
	if len(repo2.ListTenants(super)) != 1 {
		t.Fatalf("erwartete 1 Mandanten nach SQLite-Reload, bekam %d", len(repo2.ListTenants(super)))
	}
	if ok, cnt, vErr := audit.VerifyChain(auditLog2.All()); !ok || cnt != 1 || vErr != nil {
		t.Fatalf("Audit-Hashkette nach SQLite-Reload ungültig: ok=%v cnt=%d err=%v", ok, cnt, vErr)
	}
}

func TestSetDatabaseEncryptionModeIncludesTOTPAndAgentJobs(t *testing.T) {
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, err := crypto.NewEnvelopeVault(kek)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(vault, "")
	if err != nil {
		t.Fatal(err)
	}
	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, err := repo.CreateTenant(super, "enc-test", "Enc Test", "enc@example.com")
	if err != nil {
		t.Fatal(err)
	}
	scope := AccessScope{TenantID: ten.ID, Actor: "test"}
	ag := &Agent{TenantID: ten.ID, Name: "ag1"}
	if err := repo.SaveAgent(scope, ag); err != nil {
		t.Fatal(err)
	}
	job := &AgentJob{TenantID: ten.ID, AgentID: ag.ID, JobType: "deploy_cert", ConnectorType: "nginx", PayloadJSON: []byte(`{"key":"secret"}`)}
	if err := repo.EnqueueAgentJob(scope, job); err != nil {
		t.Fatal(err)
	}

	gKey := vault.DeriveSubkeyLegacy("autocert-session-signing-key-v1")
	gDEK, err := vault.WrapTenantDEK("global-users", gKey)
	if err != nil {
		t.Fatal(err)
	}
	gTotp, err := vault.SealTenantSecret("global-users", gDEK, "user_totp", "u-global", []byte("GLOBAL_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	tTotp, err := vault.SealTenantSecret(ten.ID, ten.WrappedDEK, "user_totp", "u-tenant", []byte("TENANT_SECRET"))
	if err != nil {
		t.Fatal(err)
	}
	_ = repo.SaveUser(super, &User{ID: "u-global", Username: "gadmin", GlobalRole: "GlobalSuperAdmin", TOTPSecretSealed: gTotp})
	_ = repo.SaveUser(super, &User{ID: "u-tenant", Username: "tadmin", TenantID: ten.ID, TenantRole: "TenantAdmin", TOTPSecretSealed: tTotp})

	// Switch off -> plaintext (v=0), then back on -> encrypted (v=1)
	if _, err := repo.SetDatabaseEncryptionMode(super, false); err != nil {
		t.Fatalf("disable encryption failed: %v", err)
	}
	uG, _ := repo.GetUserByID("u-global")
	uT, _ := repo.GetUserByID("u-tenant")
	if uG.TOTPSecretSealed.Version != crypto.BlobVersionPlaintext || uT.TOTPSecretSealed.Version != crypto.BlobVersionPlaintext {
		t.Fatalf("expected v=0 TOTP blobs after disabling encryption, got global=%d tenant=%d", uG.TOTPSecretSealed.Version, uT.TOTPSecretSealed.Version)
	}

	if _, err := repo.SetDatabaseEncryptionMode(super, true); err != nil {
		t.Fatalf("re-enable encryption failed: %v", err)
	}
	uG2, _ := repo.GetUserByID("u-global")
	uT2, _ := repo.GetUserByID("u-tenant")
	if uG2.TOTPSecretSealed.Version != crypto.BlobVersionAES256GCM || uT2.TOTPSecretSealed.Version != crypto.BlobVersionAES256GCM {
		t.Fatalf("expected v=1 TOTP blobs after enabling encryption, got global=%d tenant=%d", uG2.TOTPSecretSealed.Version, uT2.TOTPSecretSealed.Version)
	}

	// Verify decrypted secrets match original values (migrated to domain-separated global-secrets DEK)
	newGKey := vault.DeriveSubkey("autocert-global-secrets-dek-v1")
	newGDEK, _ := vault.WrapTenantDEK("global-users", newGKey)
	gotG, err := vault.OpenTenantSecret("global-users", newGDEK, "user_totp", "u-global", uG2.TOTPSecretSealed)
	if err != nil || string(gotG) != "GLOBAL_SECRET" {
		t.Fatalf("global TOTP roundtrip failed: err=%v val=%q", err, string(gotG))
	}
	ten2, _ := repo.GetTenant(super, ten.ID)
	gotT, err := vault.OpenTenantSecret(ten.ID, ten2.WrappedDEK, "user_totp", "u-tenant", uT2.TOTPSecretSealed)
	if err != nil || string(gotT) != "TENANT_SECRET" {
		t.Fatalf("tenant TOTP roundtrip failed: err=%v val=%q", err, string(gotT))
	}
	leased := repo.LeaseAgentJobs(ag.ID)
	if len(leased) != 1 || string(leased[0].PayloadJSON) != `{"key":"secret"}` {
		t.Fatalf("agent job roundtrip failed after encryption toggle: %+v", leased)
	}

	// AlertChannelConfig and SSOProviderConfig secrets must be sealed at rest and survive mode toggles
	if err := repo.SaveAlertConfig(super, &AlertChannelConfig{
		TenantID:         ten.ID,
		TicketHMACKey:    "ALERT_HMAC_SECRET",
		M365ClientSecret: "ALERT_M365_SECRET",
	}); err != nil {
		t.Fatalf("SaveAlertConfig: %v", err)
	}
	if err := repo.SaveSSOConfig(super, &SSOProviderConfig{
		EntraEnabled:      true,
		EntraClientSecret: "SSO_ENTRA_SECRET",
	}); err != nil {
		t.Fatalf("SaveSSOConfig: %v", err)
	}
	rawState, err := json.Marshal(repo.state)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"ALERT_HMAC_SECRET", "ALERT_M365_SECRET", "SSO_ENTRA_SECRET"} {
		if strings.Contains(string(rawState), secret) {
			t.Fatalf("secret %q stored in plaintext in persisted state", secret)
		}
	}

	if _, err := repo.SetDatabaseEncryptionMode(super, false); err != nil {
		t.Fatalf("disable encryption for alert/sso failed: %v", err)
	}
	if _, err := repo.SetDatabaseEncryptionMode(super, true); err != nil {
		t.Fatalf("re-enable encryption for alert/sso failed: %v", err)
	}
	gotAlert := repo.GetAlertConfig(super, ten.ID)
	if gotAlert.TicketHMACKey != "ALERT_HMAC_SECRET" || gotAlert.M365ClientSecret != "ALERT_M365_SECRET" {
		t.Fatalf("alert secrets roundtrip failed: %+v", gotAlert)
	}
	gotSSO := repo.GetSSOConfig()
	if gotSSO.EntraClientSecret != "SSO_ENTRA_SECRET" {
		t.Fatalf("SSO secret roundtrip failed: %q", gotSSO.EntraClientSecret)
	}
}

func TestStoreIsolationHeartbeatThrottlingAndPruning(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "autocert.db")
	sq, err := NewSQLiteBackend(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sq.Close()

	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	vault, _ := crypto.NewEnvelopeVault(kek)
	repo, _ := NewRepository(vault, "")
	if err := repo.AttachBackend(ctx, sq, "sqlite", audit.NewLogger("", "")); err != nil {
		t.Fatal(err)
	}

	super := AccessScope{IsSuperAdmin: true, Actor: "test"}
	ten, err := repo.CreateTenant(super, "iso-test", "Iso Test", "a@b.c")
	if err != nil {
		t.Fatal(err)
	}
	ten.Name = "MutatedOutside"
	if stored, _ := repo.GetTenant(super, ten.ID); stored.Name == "MutatedOutside" {
		t.Fatal("CreateTenant leaked internal state pointer")
	}

	scope := AccessScope{TenantID: ten.ID, IsSuperAdmin: true, Actor: "test"}
	ag := &Agent{TenantID: ten.ID, Name: "ag-hb"}
	if err := repo.SaveAgent(scope, ag); err != nil {
		t.Fatal(err)
	}
	// First heartbeat switches status to online -> persists
	repo.TouchAgentHeartbeat(ag.ID, "1.0.0", "linux/amd64")
	// Second immediate heartbeat with same metadata should update LastSeenAt in RAM without triggering a DB write
	repo.mu.Lock()
	firstPersist := repo.lastHeartbeatPersist[ag.ID]
	repo.mu.Unlock()
	time.Sleep(5 * time.Millisecond)
	repo.TouchAgentHeartbeat(ag.ID, "1.0.0", "linux/amd64")
	repo.mu.Lock()
	secondPersist := repo.lastHeartbeatPersist[ag.ID]
	repo.mu.Unlock()
	if !secondPersist.Equal(firstPersist) {
		t.Fatalf("expected heartbeat persistence to be throttled (%v vs %v)", secondPersist, firstPersist)
	}

	// Verify old finished jobs and old resolved incidents are pruned
	old := time.Now().UTC().Add(-40 * 24 * time.Hour)
	repo.mu.Lock()
	repo.state.AgentJobs["old-job"] = &AgentJob{ID: "old-job", TenantID: ten.ID, AgentID: ag.ID, State: "completed", CompletedAt: &old, CreatedAt: old}
	repo.state.Incidents["old-inc"] = &Incident{ID: "old-inc", TenantID: ten.ID, DedupKey: "old", State: "resolved", ResolvedAt: &old, OpenedAt: old}
	repo.pruneAgentJobsLocked(time.Now().UTC())
	repo.pruneResolvedIncidentsLocked(time.Now().UTC())
	_, jobExists := repo.state.AgentJobs["old-job"]
	_, incExists := repo.state.Incidents["old-inc"]
	repo.mu.Unlock()
	if jobExists || incExists {
		t.Fatalf("expected old finished records to be pruned: jobExists=%v incExists=%v", jobExists, incExists)
	}
}
