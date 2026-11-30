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
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
)

const (
	KeySize   = 32 // AES-256
	NonceSize = 12 // GCM Standard Nonce
	SaltSize  = 16
)

// EnvelopeVault implementiert zweistufige AES-256-GCM Envelope Encryption:
// Globaler Master-KEK -> Mandanten-spezifischer DEK -> Geheimnisse / Sub-CA Keys (mit AAD-Bindung).
// Eigene Root-CAs werden zusätzlich mit einer separaten Passphrase (Argon2id) verschlüsselt.
type EnvelopeVault struct {
	masterKEK []byte
}

// SealedBlob repräsentiert ein kryptografisch versiegeltes Objekt inkl. Nonce und Versionskennung.
type SealedBlob struct {
	Version    int    `json:"v"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ct"`
	Salt       string `json:"salt,omitempty"` // Nur bei Passphrase-geschützten Root-CA-Keys
}

// NewEnvelopeVault initialisiert den Vault mit einem 32-Byte Master-KEK.
func NewEnvelopeVault(masterKEK []byte) (*EnvelopeVault, error) {
	if len(masterKEK) != KeySize {
		return nil, fmt.Errorf("ungültige Master-KEK-Länge: erwartet %d Bytes, erhalten %d", KeySize, len(masterKEK))
	}
	kekCopy := make([]byte, KeySize)
	copy(kekCopy, masterKEK)
	return &EnvelopeVault{masterKEK: kekCopy}, nil
}

// GenerateTenantDEK erzeugt einen neuen zufälligen 256-Bit Data Encryption Key für einen Mandanten
// und gibt ihn ausschliesslich KEK-umhüllt (mit tenantID als AAD) zurück.
func (v *EnvelopeVault) GenerateTenantDEK(tenantID string) (*SealedBlob, error) {
	if tenantID == "" {
		return nil, errors.New("tenantID darf für DEK-Erzeugung nicht leer sein")
	}
	dek := make([]byte, KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer ZeroBytes(dek)

	aad := []byte("tenant-dek:" + tenantID)
	return sealGCM(v.masterKEK, dek, aad)
}

// UnwrapTenantDEK entschlüsselt den DEK eines Mandanten im Arbeitsspeicher.
// Der Aufrufer MUSS das zurückgegebene Slice nach Gebrauch mit ZeroBytes() löschen.
func (v *EnvelopeVault) UnwrapTenantDEK(tenantID string, wrappedDEK *SealedBlob) ([]byte, error) {
	if wrappedDEK == nil {
		return nil, errors.New("wrappedDEK ist nil")
	}
	aad := []byte("tenant-dek:" + tenantID)
	return openGCM(v.masterKEK, wrappedDEK, aad)
}

// SealTenantSecret verschlüsselt ein Geheimnis (z. B. Private Key, DNS-Token, Appliance-Token)
// mit dem Mandanten-DEK und bindet TenantID, Objekttyp und Objekt-ID untrennbar per GCM-AAD ein.
func (v *EnvelopeVault) SealTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, plaintext []byte) (*SealedBlob, error) {
	dek, err := v.UnwrapTenantDEK(tenantID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("mandanten-DEK konnte nicht entsperrt werden: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return sealGCM(dek, plaintext, aad)
}

// OpenTenantSecret entschlüsselt ein mandantengebundenes Geheimnis und prüft die AAD-Integrität.
// Ein Kopieren eines verschlüsselten Wertes in einen anderen Mandanten oder Objekttyp schlägt fehl.
func (v *EnvelopeVault) OpenTenantSecret(tenantID string, wrappedDEK *SealedBlob, objectType, objectID string, blob *SealedBlob) ([]byte, error) {
	dek, err := v.UnwrapTenantDEK(tenantID, wrappedDEK)
	if err != nil {
		return nil, fmt.Errorf("mandanten-DEK konnte nicht entsperrt werden: %w", err)
	}
	defer ZeroBytes(dek)

	aad := buildObjectAAD(tenantID, objectType, objectID)
	return openGCM(dek, blob, aad)
}

// SealRootCAKey verschlüsselt den Private Key einer eigenen Root-CA doppelt:
// 1. Mit einem aus der Admin-Passphrase via Argon2id abgeleiteten Schlüssel (Offline-Sperre im Betrieb)
// 2. Zusätzlich umhüllt mit dem Mandanten-DEK.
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
		Version:    1,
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
