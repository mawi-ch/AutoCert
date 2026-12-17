package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func TestPruneBackups(t *testing.T) {
	dir := t.TempDir()
	old := filepath.Join(dir, "autocert_backup_old.enc")
	fresh := filepath.Join(dir, "autocert_backup_new.enc")
	other := filepath.Join(dir, "notes.txt")
	for _, f := range []string{old, fresh, other} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-40 * 24 * time.Hour)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(other, past, past)
	if n := pruneBackups(dir, 30, time.Now()); n != 1 {
		t.Fatalf("expected 1 deleted, %d", n)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("old backup still present")
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("a foreign file must not be deleted")
	}
}

func TestCreateBackupIncludesCertEvents(t *testing.T) {
	dir := t.TempDir()
	vault, _ := acrypto.NewConfigurableEnvelopeVault(bytes.Repeat([]byte{3}, 32), true)
	repo, _ := store.NewRepository(vault, "")
	repo.RecordCertEvent("t1", "cert-1", "renewed", nil)
	fname, err := createBackup(dir, vault, repo)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(fname)
	plain, err := vault.OpenBackup(raw)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tenants    json.RawMessage         `json:"tenants"`
		CertEvents []store.StoredCertEvent `json:"cert_events"`
	}
	if err := json.Unmarshal(plain, &doc); err != nil || doc.Tenants == nil || len(doc.CertEvents) != 1 || doc.CertEvents[0].LineageID != "cert-1" {
		t.Fatalf("backup content: %v %+v", err, doc)
	}
}
