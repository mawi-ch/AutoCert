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
	vault, err := NewConfigurableEnvelopeVault(kek, true)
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
	if sealed.Version != BlobVersionAES256GCM {
		t.Fatalf("erwartet Version 1 (AES-256-GCM), erhalten: %d", sealed.Version)
	}

	// Regular decryption for tenant A must work
	opened, err := vault.OpenTenantSecret(tenantA, dekA, "target_cred", "fg-01", sealed)
	if err != nil || !bytes.Equal(opened, secret) {
		t.Fatalf("erwartet exaktes Klartextgeheimnis, Fehler=%v", err)
	}

	// Cross-tenant attack (same blob under tenant B or another object ID) MUST fail!
	if _, err := vault.OpenTenantSecret(tenantB, dekB, "target_cred", "fg-01", sealed); err == nil {
		t.Fatal("Sicherheitslücke: Cross-Tenant-Entschlüsselung hätte fehlschlagen müssen")
	}
	if _, err := vault.OpenTenantSecret(tenantA, dekA, "target_cred", "fg-02", sealed); err == nil {
		t.Fatal("Sicherheitslücke: AAD-Objekt-ID-Manipulation hätte fehlschlagen müssen")
	}

	// Check root CA passphrase protection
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

func TestToggleableDBEncryptionAndLosslessRewrap(t *testing.T) {
	kek := make([]byte, KeySize)
	_, _ = rand.Read(kek)
	vault, err := NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatal(err)
	}

	tenantID := "tenant-ch-01"
	dekEnc, err := vault.GenerateTenantDEK(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	origSecret := []byte("infomaniak-api-token-swiss-123")
	blobV1, err := vault.SealTenantSecret(tenantID, dekEnc, "dns_creds", "dns-1", origSecret)
	if err != nil || blobV1.Version != BlobVersionAES256GCM {
		t.Fatalf("v1 seal fehlgeschlagen: %v", err)
	}

	// Test live switching to unencrypted (v=0)
	vault.SetEncryptionEnabled(false)
	rawDEK, err := vault.UnwrapTenantDEK(tenantID, dekEnc)
	if err != nil {
		t.Fatal(err)
	}
	dekPlain, err := vault.WrapTenantDEK(tenantID, rawDEK)
	if err != nil || dekPlain.Version != BlobVersionPlaintext {
		t.Fatalf("erwartet DEK v=0, erhalten %+v err=%v", dekPlain, err)
	}

	blobV0, err := vault.RewrapTenantSecret(tenantID, dekEnc, dekPlain, "dns_creds", "dns-1", blobV1)
	if err != nil || blobV0.Version != BlobVersionPlaintext || blobV0.Ciphertext != string(origSecret) {
		t.Fatalf("erwartet Klartext in v=0, erhalten %+v err=%v", blobV0, err)
	}

	// And migrate back to AES-256-GCM (v=1)!
	vault.SetEncryptionEnabled(true)
	dekReEnc, err := vault.WrapTenantDEK(tenantID, rawDEK)
	if err != nil || dekReEnc.Version != BlobVersionAES256GCM {
		t.Fatal("re-wrap DEK nach v=1 fehlgeschlagen")
	}
	blobReV1, err := vault.RewrapTenantSecret(tenantID, dekPlain, dekReEnc, "dns_creds", "dns-1", blobV0)
	if err != nil || blobReV1.Version != BlobVersionAES256GCM || blobReV1.Ciphertext == string(origSecret) {
		t.Fatalf("re-wrap nach v=1 fehlgeschlagen: %+v err=%v", blobReV1, err)
	}
	// Reject forged plaintext v=0 blobs while encryption is enabled!
	if _, err := vault.OpenTenantSecret(tenantID, dekReEnc, "dns_creds", "dns-1", blobV0); err == nil {
		t.Fatal("forged v=0 secret must be rejected when encryption is enabled")
	}
	if _, err := vault.UnwrapTenantDEK(tenantID, dekPlain); err == nil {
		t.Fatal("forged v=0 DEK must be rejected when encryption is enabled")
	}

	recovered, err := vault.OpenTenantSecret(tenantID, dekReEnc, "dns_creds", "dns-1", blobReV1)
	if err != nil || !bytes.Equal(recovered, origSecret) {
		t.Fatalf("wiederhergestelltes Geheimnis stimmt nicht überein: %v", err)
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
	sig := SignReleaseArtifact(priv, "0.2.0-alpha", "windows/amd64", binary)
	if !VerifyReleaseArtifact(pub, "0.2.0-alpha", "windows/amd64", binary, sig) {
		t.Fatal("gültige Ed25519-Agent-Signatur abgelehnt")
	}
	binary[0] ^= 0xff
	if VerifyReleaseArtifact(pub, "0.2.0-alpha", "windows/amd64", binary, sig) {
		t.Fatal("manipuliertes Agent-Binary hätte abgelehnt werden müssen")
	}
}

func TestHKDFSubkeyAndLegacyFallback(t *testing.T) {
	kek := make([]byte, KeySize)
	_, _ = rand.Read(kek)
	v, err := NewConfigurableEnvelopeVault(kek, true)
	if err != nil {
		t.Fatal(err)
	}
	k1 := v.DeriveSubkey("autocert-global-secrets-dek-v1")
	k2 := v.DeriveSubkey("autocert-global-secrets-dek-v1")
	legacy := v.DeriveSubkeyLegacy("autocert-global-secrets-dek-v1")
	if !bytes.Equal(k1, k2) || len(k1) != KeySize {
		t.Fatal("DeriveSubkey must be deterministic 32-byte HKDF")
	}
	if bytes.Equal(k1, legacy) {
		t.Fatal("HKDF subkey must differ from legacy HMAC subkey")
	}
	v2, err := v.CloneWithMasterKEK(bytes.Repeat([]byte{0x22}, KeySize))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(v2.DeriveSubkey("autocert-global-secrets-dek-v1"), k1) {
		t.Fatal("cloned vault with new KEK must yield different subkey")
	}
}
