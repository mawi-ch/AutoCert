package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
)

func TestBackupVerifyAndExtract(t *testing.T) {
	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	keyPath := filepath.Join(dir, "mk")
	if err := os.WriteFile(keyPath, []byte("0909090909090909090909090909090909090909090909090909090909090909"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOCERT_MASTER_KEY_FILE", keyPath)
	_ = key
	vault, err := acrypto.NewConfigurableEnvelopeVault(bytes.Repeat([]byte{9}, 32), false)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := vault.SealBackup([]byte(`{"tenants":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "b.enc")
	_ = os.WriteFile(f, enc, 0o600)
	if err := backupVerify(f); err != nil {
		t.Fatalf("verify: %v", err)
	}
	out := filepath.Join(dir, "out.json")
	if err := backupExtract(f, out); err != nil {
		t.Fatalf("extract: %v", err)
	}
	if err := backupExtract(f, out); err == nil {
		t.Fatal("Überschreiben hätte abgelehnt werden müssen")
	}
	enc[len(enc)-5] ^= 1
	_ = os.WriteFile(f, enc, 0o600)
	if backupVerify(f) == nil {
		t.Fatal("manipuliertes Backup akzeptiert")
	}
}
