package store

import (
	"context"
	"path/filepath"
	"testing"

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

	// Neu laden aus derselben SQLite-Datei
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
