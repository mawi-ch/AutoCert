package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestEnvelopeVaultTenantIsolationAndRootPassphrase(t *testing.T) {
	kek := make([]byte, KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatal(err)
	}
	vault, err := NewEnvelopeVault(kek)
	if err != nil {
		t.Fatal(err)
	}

	tenantA := "tenant-aaaa-1111"
	tenantB := "tenant-bbbb-2222"

	dekA, err := vault.GenerateTenantDEK(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	dekB, err := vault.GenerateTenantDEK(tenantB)
	if err != nil {
		t.Fatal(err)
	}

	secret := []byte("fortigate-super-secret-api-token")
	sealed, err := vault.SealTenantSecret(tenantA, dekA, "target_cred", "fg-01", secret)
	if err != nil {
		t.Fatal(err)
	}

	// Reguläre Entschlüsselung für Mandant A muss funktionieren
	opened, err := vault.OpenTenantSecret(tenantA, dekA, "target_cred", "fg-01", sealed)
	if err != nil || !bytes.Equal(opened, secret) {
		t.Fatalf("erwartet exaktes Klartextgeheimnis, Fehler=%v", err)
	}

	// Cross-Tenant-Angriff (gleiches Blob unter Mandant B oder anderer Objekt-ID) MUSS fehlschlagen!
	if _, err := vault.OpenTenantSecret(tenantB, dekB, "target_cred", "fg-01", sealed); err == nil {
		t.Fatal("Sicherheitslücke: Cross-Tenant-Entschlüsselung hätte fehlschlagen müssen")
	}
	if _, err := vault.OpenTenantSecret(tenantA, dekA, "target_cred", "fg-02", sealed); err == nil {
		t.Fatal("Sicherheitslücke: AAD-Objekt-ID-Manipulation hätte fehlschlagen müssen")
	}

	// Root-CA Passphrase-Schutz prüfen
	rootPEM := []byte("-----BEGIN EC PRIVATE KEY-----\nROOT-SECRET\n-----END EC PRIVATE KEY-----")
	rootSealed, err := vault.SealRootCAKey(tenantA, dekA, "root-ca-1", rootPEM, "CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vault.OpenRootCAKey(tenantA, dekA, "root-ca-1", rootSealed, "WrongPassphrase123!"); err == nil {
		t.Fatal("falsche Root-CA-Passphrase hätte abgelehnt werden müssen")
	}
	unlockedRoot, err := vault.OpenRootCAKey(tenantA, dekA, "root-ca-1", rootSealed, "CorrectHorseBatteryStaple!")
	if err != nil || !bytes.Equal(unlockedRoot, rootPEM) {
		t.Fatalf("Root-CA-Entsperrung fehlgeschlagen: %v", err)
	}
}

func TestArgon2idAndEd25519ReleaseSigning(t *testing.T) {
	hash, err := HashPassword("UltraStrongAdmin#2026")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword("UltraStrongAdmin#2026", hash) {
		t.Fatal("gültiges Passwort wurde nicht akzeptiert")
	}
	if VerifyPassword("WrongAdmin#2026", hash) {
		t.Fatal("falsches Passwort wurde fälschlich akzeptiert")
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binary := []byte("fake-autocert-agent-windows-amd64-binary")
	sig := SignReleaseArtifact(priv, "1.2.0", "windows/amd64", binary)
	if !VerifyReleaseArtifact(pub, "1.2.0", "windows/amd64", binary, sig) {
		t.Fatal("gültige Ed25519-Agent-Signatur abgelehnt")
	}
	binary[0] ^= 0xff
	if VerifyReleaseArtifact(pub, "1.2.0", "windows/amd64", binary, sig) {
		t.Fatal("manipuliertes Agent-Binary hätte abgelehnt werden müssen")
	}
}
