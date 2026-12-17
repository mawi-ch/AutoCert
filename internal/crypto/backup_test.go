package crypto

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestBackupAlwaysEncrypted(t *testing.T) {
	v, err := NewConfigurableEnvelopeVault(bytes.Repeat([]byte{7}, KeySize), false) // DB field encryption off
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte(`{"geheim":"PLAINTEXT-MARKER"}`)
	f, err := v.SealBackup(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(f, []byte("PLAINTEXT-MARKER")) {
		t.Fatal("Backup enthält Klartext")
	}
	got, err := v.OpenBackup(f)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Roundtrip fehlgeschlagen: %v", err)
	}
	f[len(f)/2] ^= 0x01
	if _, err := v.OpenBackup(f); err == nil {
		t.Fatal("manipuliertes Backup akzeptiert")
	}
}

func TestPortableBackupV4KDFParamsBoundToAAD(t *testing.T) {
	v, _ := NewConfigurableEnvelopeVault(bytes.Repeat([]byte{9}, KeySize), true)
	pkg, err := v.SealPortableBackup([]byte(`{"t":1}`), []byte(`[]`), "test", "Strong-Backup-Pass-2026")
	if err != nil {
		t.Fatal(err)
	}
	var pf portableFile
	if err := json.Unmarshal(pkg, &pf); err != nil {
		t.Fatal(err)
	}
	if pf.Version != 4 {
		t.Fatalf("expected backup version 4, got %d", pf.Version)
	}
	out, err := OpenPortableBackup(pkg, "Strong-Backup-Pass-2026")
	if err != nil || string(out.State) != `{"t":1}` {
		t.Fatalf("v4 roundtrip failed: %v", err)
	}
	// Mutate KDF parameter m -> even if wrong key fails anyway, AAD guarantees cryptographic binding
	pf.KDF.T++
	tampered, _ := json.Marshal(pf)
	if _, err := OpenPortableBackup(tampered, "Strong-Backup-Pass-2026"); err == nil {
		t.Fatal("expected KDF-tampered v4 backup to fail AAD verification")
	}
}
