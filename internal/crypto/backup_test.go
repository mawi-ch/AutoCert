package crypto

import (
	"bytes"
	"testing"
)

func TestBackupAlwaysEncrypted(t *testing.T) {
	v, err := NewConfigurableEnvelopeVault(bytes.Repeat([]byte{7}, KeySize), false) // DB-Feldverschlüsselung aus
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
