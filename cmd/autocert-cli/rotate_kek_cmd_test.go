package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestRotateKEKOfflineCommand(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	_ = os.MkdirAll(dataDir, 0o700)
	keyFile := filepath.Join(dir, "master_key")
	oldKEK := bytes.Repeat([]byte{0x11}, acrypto.KeySize)
	if err := os.WriteFile(keyFile, []byte(hex.EncodeToString(oldKEK)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	vault, _ := acrypto.NewConfigurableEnvelopeVault(oldKEK, true)
	repo, _ := store.NewRepository(vault, dataDir)
	auditLog := audit.NewLogger("", "cef")
	auditLog.SetMACKey(audit.DeriveAuditMACKey(oldKEK))
	dbPath := filepath.Join(dataDir, "autocert.db")
	sq, err := store.NewSQLiteBackend(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.AttachBackend(context.Background(), sq, "sqlite", auditLog); err != nil {
		t.Fatal(err)
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: "setup"}
	ten, err := repo.CreateTenant(super, "acme", "Acme Corp", "ops@acme.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveSSOConfig(super, &store.SSOProviderConfig{
		EntraEnabled:      true,
		EntraClientSecret: "ENTRA_SECRET_BEFORE_ROTATION",
	}); err != nil {
		t.Fatal(err)
	}
	auditLog.Record(ten.ID, "setup", "127.0.0.1", "tenant.created", "tenant", ten.ID, nil)
	repo.SyncAudit()
	sq.Close()

	if err := rotateKEKWithPaths(dataDir, keyFile, dbPath); err != nil {
		t.Fatalf("rotateKEKWithPaths failed: %v", err)
	}

	newKEK, err := config.LoadOrInitMasterKey(keyFile, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(oldKEK, newKEK) {
		t.Fatal("expected master key file to change after rotation")
	}

	// Re-open with new KEK: tenant DEK, global SSO secret, and audit chain MAC must all verify cleanly.
	vault2, _ := acrypto.NewConfigurableEnvelopeVault(newKEK, true)
	repo2, _ := store.NewRepository(vault2, dataDir)
	auditLog2 := audit.NewLogger("", "cef")
	auditLog2.SetMACKey(audit.DeriveAuditMACKey(newKEK))
	sq2, err := store.NewSQLiteBackend(context.Background(), dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer sq2.Close()
	if err := repo2.AttachBackend(context.Background(), sq2, "sqlite", auditLog2); err != nil {
		t.Fatal(err)
	}
	if errMsg := repo2.AuditIntegrityError(); errMsg != "" {
		t.Fatalf("audit integrity error after KEK rotation: %s", errMsg)
	}
	if sso := repo2.GetSSOConfig(); sso.EntraClientSecret != "ENTRA_SECRET_BEFORE_ROTATION" {
		t.Fatalf("SSO secret lost or corrupted after rotation: %q", sso.EntraClientSecret)
	}
	ten2, _ := repo2.GetTenant(super, ten.ID)
	if _, err := vault2.UnwrapTenantDEK(ten.ID, ten2.WrappedDEK); err != nil {
		t.Fatalf("new vault cannot unwrap rotated tenant DEK: %v", err)
	}
	if _, err := vault.UnwrapTenantDEK(ten.ID, ten2.WrappedDEK); err == nil {
		t.Fatal("old vault must NOT be able to unwrap rotated tenant DEK")
	}
}
