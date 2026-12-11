package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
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

	BlobVersionPlaintext = 0 // plain text in the database (when DB field encryption is disabled)
	BlobVersionAES256GCM = 1 // AES-256-GCM envelope encryption with tenant DEK & AAD
)

// EnvelopeVault implements two-tier AES-256-GCM envelope encryption (v=1)
// and an optionally switchable plain-text mode (v=0) for the database including lossless live migration.
type EnvelopeVault struct {
	mu                sync.RWMutex
	masterKEK         []byte
	encryptionEnabled bool
}

// SealedBlob represents a stored secret (version 1 = AES-256-GCM, version 0 = plain text).
type SealedBlob struct {
	Version    int    `json:"v"`
	Nonce      string `json:"nonce,omitempty"`
	Ciphertext string `json:"ct"`
	Encoding   string `json:"enc,omitempty"`  // for v=0: "utf8" or "hex"
	Salt       string `json:"salt,omitempty"` // only for passphrase-protected root CA keys
}

// NewEnvelopeVault initializes the vault with a 32-byte master KEK (encryption enabled by default).
func NewEnvelopeVault(masterKEK []byte) (*EnvelopeVault, error) {
	return NewConfigurableEnvelopeVault(masterKEK, true)
}

// NewConfigurableEnvelopeVault initializes the vault with a selectable initial state for DB field encryption.
func NewConfigurableEnvelopeVault(masterKEK []byte, encryptionEnabled bool) (*EnvelopeVault, error) {
	if len(masterKEK) != KeySize {
		return nil, fmt.Errorf("invalid master KEK length: expected %d bytes, got %d", KeySize, len(masterKEK))
	}
	kekCopy := make([]byte, KeySize)
	copy(kekCopy, masterKEK)
	return &EnvelopeVault{
		masterKEK:         kekCopy,
		encryptionEnabled: encryptionEnabled,
	}, nil
}

// IsEncryptionEnabled reports whether new/migrated DB fields are stored AES-256-GCM encrypted.
func (v *EnvelopeVault) IsEncryptionEnabled() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.encryptionEnabled
}

// SetEncryptionEnabled switches the write mode for DB field encryption.
func (v *EnvelopeVault) SetEncryptionEnabled(enabled bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.encryptionEnabled = enabled
}

// GenerateTenantDEK creates a new random 256-bit data encryption key for a tenant.
func (v *EnvelopeVault) GenerateTenantDEK(tenantID string) (*SealedBlob, error) {
	if tenantID == "" {
		return nil, errors.New("tenantID must not be empty for DEK generation")
	}
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer ZeroBytes(dek)

	return v.WrapTenantDEK(tenantID, dek)
}

// WrapTenantDEK stores an existing tenant DEK according to the current encryption mode (v=1 or v=0).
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

// UnwrapTenantDEK reads a tenant's DEK. Plain-text DEKs (v=0) are rejected whenever DB encryption is active.
func (v *EnvelopeVault) UnwrapTenantDEK(tenantID string, wrappedDEK *SealedBlob) ([]byte, error) {
	return v.unwrapTenantDEK(tenantID, wrappedDEK, false)
}

func (v *EnvelopeVault) unwrapTenantDEK(tenantID string, wrappedDEK *SealedBlob, allowPlaintextDuringMigration bool) ([]byte, error) {
	if wrappedDEK == nil {
		return nil, errors.New("wrappedDEK is nil")
	}
	if wrappedDEK.Version == BlobVersionPlaintext {
		if v.IsEncryptionEnabled() && !allowPlaintextDuringMigration {
			return nil, errors.New("plaintext secret rejected while database field encryption is enabled")
		}
		raw, err := hex.DecodeString(wrappedDEK.Ciphertext)
		if err != nil || len(raw) != KeySize {
			return nil, errors.New("invalid unencrypted tenant DEK")
		}
		return raw, nil
	}
	aad := []byte("tenant-dek:" + tenantID)
	return openGCM(v.masterKEK, wrappedDEK, aad)
}

// SealTenantSecret stores a secret, depending on the mode, AES-256-GCM encrypted (v=1) or in plain text (v=0).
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
		return nil, fmt.Errorf("tenant DEK could not be unlocked: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return sealGCM(dek, plaintext, aad)
}

// OpenTenantSecret reads a secret; v=0 plaintext blobs are rejected whenever DB encryption is enabled.
func (v *EnvelopeVault) OpenTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, blob *SealedBlob) ([]byte, error) {
	return v.openTenantSecret(tenantID, wrappedDEK, objectType, objectID, blob, false)
}

func (v *EnvelopeVault) openTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, blob *SealedBlob, allowPlaintextDuringMigration bool) ([]byte, error) {
	if blob == nil {
		return nil, errors.New("secret blob is nil")
	}
	if blob.Version == BlobVersionPlaintext {
		if v.IsEncryptionEnabled() && !allowPlaintextDuringMigration {
			return nil, errors.New("plaintext secret rejected while database field encryption is enabled")
		}
		if blob.Encoding == "hex" {
			return hex.DecodeString(blob.Ciphertext)
		}
		cp := make([]byte, len(blob.Ciphertext))
		copy(cp, blob.Ciphertext)
		return cp, nil
	}

	dek, err := v.unwrapTenantDEK(tenantID, wrappedDEK, allowPlaintextDuringMigration)
	if err != nil {
		return nil, fmt.Errorf("tenant DEK could not be unlocked: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return openGCM(dek, blob, aad)
}

// RewrapTenantSecret losslessly converts a single secret into the currently active mode (v=0 <-> v=1).
func (v *EnvelopeVault) RewrapTenantSecret(tenantID string, currentDEK, newDEK *SealedBlob, objectType, objectID string, blob *SealedBlob) (*SealedBlob, error) {
	if blob == nil {
		return nil, nil
	}
	// Preserve the Argon2id salt of a root CA across the outer migration, if present!
	origSalt := blob.Salt
	plain, err := v.openTenantSecret(tenantID, currentDEK, objectType, objectID, blob, true)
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

// SealRootCAKey encrypts the private key of an own root CA with the admin passphrase (Argon2id)
// and additionally stores it in the respective tenant storage mode.
func (v *EnvelopeVault) SealRootCAKey(tenantID string, wrappedDEK *SealedBlob, caID string, rootKeyPEM []byte, passphrase string) (*SealedBlob, error) {
	if len(passphrase) < 12 {
		return nil, errors.New("root CA passphrase must be at least 12 characters long")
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

// OpenRootCAKey briefly unlocks the private key of an own root CA in RAM for a signing operation.
func (v *EnvelopeVault) OpenRootCAKey(tenantID string, wrappedDEK *SealedBlob, caID string, blob *SealedBlob, passphrase string) ([]byte, error) {
	if blob == nil || blob.Salt == "" {
		return nil, errors.New("invalid root CA key blob (no salt present)")
	}
	salt, err := base64.RawStdEncoding.DecodeString(blob.Salt)
	if err != nil {
		return nil, fmt.Errorf("invalid root CA salt: %w", err)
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
		return nil, errors.New("damaged inner root CA ciphertext")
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
		return nil, errors.New("unlocking the root CA failed (wrong passphrase or tampered data)")
	}
	return plain, nil
}

// argon2Sem bounds concurrent Argon2id derivations (64 MiB each) to mitigate memory-exhaustion DoS.
var argon2Sem = make(chan struct{}, 8)

// HashPassword creates an Argon2id password hash in PHC format.
func HashPassword(password string) (string, error) {
	if len(password) < 10 {
		return "", errors.New("password must be at least 10 characters long")
	}
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	argon2Sem <- struct{}{}
	hash := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	<-argon2Sem
	return fmt.Sprintf("$argon2id$v=19$m=65536,t=3,p=4$%s$%s",
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

// VerifyPassword checks a plain-text password in constant time against an Argon2id hash.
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
	if timeCost == 0 || timeCost > 10 || memory == 0 || memory > 1024*1024 || threads == 0 || threads > 16 {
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
	argon2Sem <- struct{}{}
	computed := argon2.IDKey([]byte(password), salt, timeCost, memory, threads, uint32(len(expected)))
	<-argon2Sem
	return subtle.ConstantTimeCompare(computed, expected) == 1
}

// SignReleaseArtifact signs an agent release binary with Ed25519 over its SHA-256 digest.
func SignReleaseArtifact(priv ed25519.PrivateKey, version, osArch string, binaryData []byte) string {
	digest := sha256.Sum256(binaryData)
	msg := fmt.Sprintf("autocert-agent:%s:%s:%x", version, osArch, digest)
	sig := ed25519.Sign(priv, []byte(msg))
	return base64.StdEncoding.EncodeToString(sig)
}

// VerifyReleaseArtifact checks the SHA-256 and Ed25519 signature of an agent update before execution.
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

// ComputeHMACSHA256 computes an HMAC-SHA256 (e.g. for ACME EAB or signed webhooks).
func ComputeHMACSHA256(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return mac.Sum(nil)
}

// ZeroBytes overwrites sensitive key data in RAM with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// DeriveSubkey derives a deterministic 32-byte subkey from the vault's master KEK
// using HKDF-SHA256 (RFC 5869) with the given domain-separation info label.
func (v *EnvelopeVault) DeriveSubkey(label string) []byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	key, err := hkdf.Key(sha256.New, v.masterKEK, nil, label, KeySize)
	if err != nil {
		return ComputeHMACSHA256(v.masterKEK, []byte(label))
	}
	return key
}

// DeriveSubkeyLegacy reproduces the pre-HKDF HMAC-SHA256 subkey derivation so existing
// database blobs can be opened and seamlessly re-encrypted under HKDF during migrations.
func (v *EnvelopeVault) DeriveSubkeyLegacy(label string) []byte {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return ComputeHMACSHA256(v.masterKEK, []byte(label))
}

// CloneWithMasterKEK returns a new EnvelopeVault configured with the same encryption mode
// and a new 32-byte master KEK (used during master KEK rotation).
func (v *EnvelopeVault) CloneWithMasterKEK(newMasterKEK []byte) (*EnvelopeVault, error) {
	return NewConfigurableEnvelopeVault(newMasterKEK, v.IsEncryptionEnabled())
}

func deriveArgon2idKey(passphrase string, salt []byte) []byte {
	argon2Sem <- struct{}{}
	defer func() { <-argon2Sem }()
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
		return nil, errors.New("invalid GCM nonce")
	}
	ct, err := base64.RawStdEncoding.DecodeString(blob.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid GCM ciphertext")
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
