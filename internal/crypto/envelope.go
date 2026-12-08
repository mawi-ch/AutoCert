package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // GCM Standard Nonce
	SaltSize  = 16

	BlobVersionPlaintext = 0 // Klartext in der Datenbank (wenn DB-Feldverschlüsselung deaktiviert ist)
	BlobVersionAES256GCM = 1 // AES-256-GCM Envelope Encryption mit Tenant-DEK & AAD
)

// EnvelopeVault implementiert zweistufige AES-256-GCM Envelope Encryption (v=1)
// sowie einen optional schaltbaren Klartext-Modus (v=0) für die Datenbank inkl. verlustfreier Live-Migration.
type EnvelopeVault struct {
	mu                sync.RWMutex
	masterKEK         []byte
	encryptionEnabled bool
}

// SealedBlob repräsentiert ein gespeichertes Geheimnis (Version 1 = AES-256-GCM, Version 0 = Klartext).
type SealedBlob struct {
	Version    int    `json:"v"`
	Nonce      string `json:"nonce,omitempty"`
	Ciphertext string `json:"ct"`
	Encoding   string `json:"enc,omitempty"`  // bei v=0: "utf8" oder "hex"
	Salt       string `json:"salt,omitempty"` // Nur bei Passphrase-geschützten Root-CA-Keys
}

// NewEnvelopeVault initialisiert den Vault mit einem 32-Byte Master-KEK (Verschlüsselung standardmässig aktiv).
func NewEnvelopeVault(masterKEK []byte) (*EnvelopeVault, error) {
	return NewConfigurableEnvelopeVault(masterKEK, true)
}

// NewConfigurableEnvelopeVault initialisiert den Vault mit wählbarem Startzustand für die DB-Feldverschlüsselung.
func NewConfigurableEnvelopeVault(masterKEK []byte, encryptionEnabled bool) (*EnvelopeVault, error) {
	if len(masterKEK) != KeySize {
		return nil, fmt.Errorf("ungültige Master-KEK-Länge: erwartet %d Bytes, erhalten %d", KeySize, len(masterKEK))
	}
	kekCopy := make([]byte, KeySize)
	copy(kekCopy, masterKEK)
	return &EnvelopeVault{
		masterKEK:         kekCopy,
		encryptionEnabled: encryptionEnabled,
	}, nil
}

// IsEncryptionEnabled meldet, ob neue/migrierte DB-Felder AES-256-GCM-verschlüsselt abgelegt werden.
func (v *EnvelopeVault) IsEncryptionEnabled() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.encryptionEnabled
}

// SetEncryptionEnabled schaltet den Schreibmodus für die DB-Feldverschlüsselung um.
func (v *EnvelopeVault) SetEncryptionEnabled(enabled bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.encryptionEnabled = enabled
}

// GenerateTenantDEK erzeugt einen neuen zufälligen 256-Bit Data Encryption Key für einen Mandanten.
func (v *EnvelopeVault) GenerateTenantDEK(tenantID string) (*SealedBlob, error) {
	if tenantID == "" {
		return nil, errors.New("tenantID darf für DEK-Erzeugung nicht leer sein")
	}
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer ZeroBytes(dek)

	return v.WrapTenantDEK(tenantID, dek)
}

// WrapTenantDEK speichert einen vorhandenen Mandanten-DEK gemäss aktuellem Verschlüsselungsmodus (v=1 oder v=0).
func (v *EnvelopeVault) WrapTenantDEK(tenantID string, dek []byte) (*SealedBlob, error) {
	if !v.IsEncryptionEnabled() {
		return &SealedBlob{
			Version:    BlobVersionPlaintext,
			Encoding:   "hex",
			Ciphertext: hex.EncodeToString(dek),
		}, nil
	}
	aad := []byte("tenant-dek:" + tenantID)
	return sealGCM(v.masterKEK, dek, aad)
}

// UnwrapTenantDEK liest den DEK eines Mandanten unabhängig davon, ob er als v=0 (Klartext-Hex) oder v=1 (KEK-GCM) vorliegt.
func (v *EnvelopeVault) UnwrapTenantDEK(tenantID string, wrappedDEK *SealedBlob) ([]byte, error) {
	if wrappedDEK == nil {
		return nil, errors.New("wrappedDEK ist nil")
	}
	if wrappedDEK.Version == BlobVersionPlaintext {
		raw, err := hex.DecodeString(wrappedDEK.Ciphertext)
		if err != nil || len(raw) != KeySize {
			return nil, errors.New("ungültiger unverschlüsselter Tenant-DEK")
		}
		return raw, nil
	}
	aad := []byte("tenant-dek:" + tenantID)
	return openGCM(v.masterKEK, wrappedDEK, aad)
}

// SealTenantSecret speichert ein Geheimnis je nach Modus AES-256-GCM-verschlüsselt (v=1) oder im Klartext (v=0).
func (v *EnvelopeVault) SealTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, plaintext []byte) (*SealedBlob, error) {
	if !v.IsEncryptionEnabled() {
		return &SealedBlob{
			Version:    BlobVersionPlaintext,
			Encoding:   "utf8",
			Ciphertext: string(plaintext),
		}, nil
	}
	dek, err := v.UnwrapTenantDEK(tenantID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("mandanten-DEK konnte nicht entsperrt werden: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return sealGCM(dek, plaintext, aad)
}

// OpenTenantSecret liest ein Geheimnis transparent sowohl aus v=0 (Klartext) als auch aus v=1 (AES-256-GCM).
func (v *EnvelopeVault) OpenTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, blob *SealedBlob) ([]byte, error) {
	if blob == nil {
		return nil, errors.New("secret blob ist nil")
	}
	if blob.Version == BlobVersionPlaintext {
		if blob.Encoding == "hex" {
			return hex.DecodeString(blob.Ciphertext)
		}
		cp := make([]byte, len(blob.Ciphertext))
		copy(cp, blob.Ciphertext)
		return cp, nil
	}

	dek, err := v.UnwrapTenantDEK(tenantID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("mandanten-DEK konnte nicht entsperrt werden: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return openGCM(dek, blob, aad)
}

// RewrapTenantSecret konvertiert ein einzelnes Geheimnis verlustfrei in den aktuell aktiven Modus (v=0 <-> v=1).
func (v *EnvelopeVault) RewrapTenantSecret(tenantID string, currentDEK, newDEK *SealedBlob, objectType, objectID string, blob *SealedBlob) (*SealedBlob, error) {
	if blob == nil {
		return nil, nil
	}
	// Bewahre ggf. das Argon2id-Salt einer Root-CA über die äußere Migration hinweg!
	origSalt := blob.Salt
	plain, err := v.OpenTenantSecret(tenantID, currentDEK, objectType, objectID, blob)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(plain)

	rewrapped, err := v.SealTenantSecret(tenantID, newDEK, objectType, objectID, plain)
	if err != nil {
		return nil, err
	}
	rewrapped.Salt = origSalt
	return rewrapped, nil
}

// SealRootCAKey verschlüsselt den Private Key einer eigenen Root-CA mit der Admin-Passphrase (Argon2id)
// und legt ihn zusätzlich im jeweiligen Mandanten-Speichermodus ab.
func (v *EnvelopeVault) SealRootCAKey(tenantID string, wrappedDEK *SealedBlob, caID string, rootKeyPEM []byte, passphrase string) (*SealedBlob, error) {
	if len(passphrase) < 12 {
		return nil, errors.New("root-CA-Passphrase muss mindestens 12 Zeichen lang sein")
	}
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	passKey := deriveArgon2idKey(passphrase, salt)
	defer ZeroBytes(passKey)

	innerAAD := []byte("root-ca-pass:" + tenantID + ":" + caID)
	innerBlob, err := sealGCM(passKey, rootKeyPEM, innerAAD)
	if err != nil {
		return nil, err
	}
	innerBytes := []byte(innerBlob.Nonce + "." + innerBlob.Ciphertext)

	outerBlob, err := v.SealTenantSecret(tenantID, wrappedDEK, "root_ca_key", caID, innerBytes)
	if err != nil {
		return nil, err
	}
	outerBlob.Salt = base64.RawStdEncoding.EncodeToString(salt)
	return outerBlob, nil
}

// OpenRootCAKey entsperrt den Private Key einer eigenen Root-CA kurzzeitig im RAM für eine Signierung.
func (v *EnvelopeVault) OpenRootCAKey(tenantID string, wrappedDEK *SealedBlob, caID string, blob *SealedBlob, passphrase string) ([]byte, error) {
	if blob == nil || blob.Salt == "" {
		return nil, errors.New("ungültiger Root-CA-Keyblob (kein Salt vorhanden)")
	}
	salt, err := base64.RawStdEncoding.DecodeString(blob.Salt)
	if err != nil {
		return nil, fmt.Errorf("ungültiges Root-CA-Salt: %w", err)
	}

	innerBytes, err := v.OpenTenantSecret(tenantID, wrappedDEK, "root_ca_key", caID, blob)
	if err != nil {
		return nil, err
	}
	defer ZeroBytes(innerBytes)

	sep := -1
	for i, b := range innerBytes {
		if b == '.' {
			sep = i
			break
		}
	}
	if sep <= 0 {
		return nil, errors.New("beschädigtes inneres Root-CA-Chiffrat")
	}

	passKey := deriveArgon2idKey(passphrase, salt)
	defer ZeroBytes(passKey)

	innerBlob := &SealedBlob{
		Version:    1,
		Nonce:      string(innerBytes[:sep]),
		Ciphertext: string(innerBytes[sep+1:]),
	}
	innerAAD := []byte("root-ca-pass:" + tenantID + ":" + caID)
	plain, err := openGCM(passKey, innerBlob, innerAAD)
	if err != nil {
		return nil, errors.New("entsperren der Root-CA fehlgeschlagen (falsche Passphrase oder manipulierte Daten)")
	}
	return plain, nil
}

// HashPassword erstellt einen Argon2id-Passwort-Hash im PHC-Format.
func HashPassword(password string) (string, error) {
	if len(password) < 10 {
		return "", errors.New("passwort muss mindestens 10 Zeichen lang sein")
	}
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	hash := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword prüft ein Klartextpasswort zeitkonstant gegen einen Argon2id-Hash.
func VerifyPassword(password, encodedHash string) bool {
	var version int
	var memory, timeCost uint32
	var threads uint8
	parts := splitPHC(encodedHash)
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return false
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &timeCost, &threads); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	computed := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(computed, expected) == 1
}

// SignReleaseArtifact signiert ein Agent-Release-Binary mit Ed25519 über dessen SHA-256-Digest.
func SignReleaseArtifact(priv ed25519.PrivateKey, version, osArch string, binaryData []byte) string {
	digest := sha256.Sum256(binaryData)
	msg := fmt.Sprintf("autocert-agent:%s:%s:%x", version, osArch, digest)
	sig := ed25519.Sign(priv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyReleaseArtifact prüft SHA-256 und Ed25519-Signatur eines Agent-Updates vor der Ausführung.
func VerifyReleaseArtifact(pub ed25519.PublicKey, version, osArch string, binaryData []byte, signatureB64 string) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	digest := sha256.Sum256(binaryData)
	msg := fmt.Sprintf("autocert-agent:%s:%s:%x", version, osArch, digest)
	return ed25519.Verify(pub, []byte(msg), sig)
}

// ComputeHMACSHA256 berechnet einen HMAC-SHA256 (z. B. für ACME EAB oder signierte Webhooks).
func ComputeHMACSHA256(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return mac.Sum(nil)
}

// ZeroBytes überschreibt sensible Schlüsseldaten im RAM mit Nullen.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func deriveArgon2idKey(passphrase string, salt []byte) []byte {
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, KeySize)
}

func buildObjectAAD(tenantID, objectType, objectID string) []byte {
	return []byte(fmt.Sprintf("autocert:v1:%s:%s:%s", tenantID, objectType, objectID))
}

func sealGCM(key, plaintext, aad []byte) (*SealedBlob, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	return &SealedBlob{
		Version:    BlobVersionAES256GCM,
		Nonce:      base64.RawStdEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawStdEncoding.EncodeToString(ct),
	}, nil
}

func openGCM(key []byte, blob *SealedBlob, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := base64.RawStdEncoding.DecodeString(blob.Nonce)
	if err != nil || len(nonce) != NonceSize {
		return nil, errors.New("ungültige GCM-Nonce")
	}
	ct, err := base64.RawStdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return nil, errors.New("ungültiges GCM-Chiffrat")
	}
	return gcm.Open(nil, nonce, ct, aad)
}

func splitPHC(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '$' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}
