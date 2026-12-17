package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mawi-ch/AutoCert/internal/audit"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// Backup download -> restore into an empty directory -> the server start path loads tenant, audit chain and master key.
func TestPortableBackupRestoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	kek := bytes.Repeat([]byte{7}, 32)
	vault, _ := acrypto.NewConfigurableEnvelopeVault(kek, true)
	repo, _ := store.NewRepository(vault, "")
	tenant, err := repo.CreateTenant(store.AccessScope{IsSuperAdmin: true}, "rt-kunde", "RT", "rt@test.ch")
	if err != nil {
		t.Fatal(err)
	}
	repo.RecordCertEvent(tenant.ID, "cert-1", "renewed", map[string]string{"serial": "01"})
	src := audit.NewLogger("", "cef")
	src.SetMACKey(audit.DeriveAuditMACKey(kek))
	src.Record("", "admin", "127.0.0.1", "test.event", "test", "x", nil)
	state, _ := repo.ExportSnapshot()
	auditJSON, _ := json.Marshal(src.All())
	events, _ := repo.ExportCertEvents(context.Background())
	eventsJSON, _ := json.Marshal(events)
	file, err := vault.SealPortableBackup(state, auditJSON, eventsJSON, "test", "Backup-Passwort-2026")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "b.acbk")
	_ = os.WriteFile(path, file, 0o600)
	keyFile := filepath.Join(dir, "secrets", "mk")
	dataDir := filepath.Join(dir, "data")
	t.Setenv("AUTOCERT_MASTER_KEY_FILE", keyFile)
	t.Setenv("AUTOCERT_SQLITE_PATH", "")

	if err := backupRestore(path, dataDir, "falsches-Passwort-1"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := backupRestore(path, dataDir, "Backup-Passwort-2026"); err != nil {
		t.Fatal(err)
	}
	if err := backupRestore(path, dataDir, "Backup-Passwort-2026"); err == nil {
		t.Fatal("existing data overwritten")
	}

	loadedKEK, err := config.LoadOrInitMasterKey(keyFile, false)
	if err != nil || !bytes.Equal(loadedKEK, kek) {
		t.Fatalf("master key not restored: %v", err)
	}
	v2, _ := acrypto.NewConfigurableEnvelopeVault(loadedKEK, true)
	r2, _ := store.NewRepository(v2, dataDir)
	backend, err := store.NewSQLiteBackend(context.Background(), filepath.Join(dataDir, "autocert.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	log2 := audit.NewLogger("", "cef")
	if err := r2.AttachBackend(context.Background(), backend, "sqlite", log2); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.GetTenantBySlug("rt-kunde"); err != nil {
		t.Errorf("tenant missing after restore: %v", err)
	}
	if n := len(log2.All()); n != 1 {
		t.Errorf("audit chain: %d entries instead of 1", n)
	}
	if evs, err := r2.ExportCertEvents(context.Background()); err != nil || len(evs) != 1 || evs[0].Code != "renewed" || evs[0].Args["serial"] != "01" {
		t.Errorf("timeline not restored: %+v %v", evs, err)
	}
}
