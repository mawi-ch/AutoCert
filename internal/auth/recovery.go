package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"strings"
)

const (
	recoveryCodeCount = 10
	recoveryCodeBytes = 7 // 56 Bit Entropie -> 12 Base32-Zeichen
)

// GenerateRecoveryCodes erzeugt Einmal-Wiederherstellungscodes (Format xxxx-xxxx-xxxx) für den Verlust des
// Authenticators. Zurückgegeben werden die Klartextcodes (einmalig anzuzeigen) und ihre SHA-256-Hashes (zum Speichern).
func GenerateRecoveryCodes() (plain []string, hashes []string, err error) {
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	for i := 0; i < recoveryCodeCount; i++ {
		raw := make([]byte, recoveryCodeBytes)
		if _, err := rand.Read(raw); err != nil {
			return nil, nil, err
		}
		s := strings.ToLower(enc.EncodeToString(raw))[:12]
		plain = append(plain, s[0:4]+"-"+s[4:8]+"-"+s[8:12])
		hashes = append(hashes, hashRecoveryCode(s))
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode entfernt Trenner und vereinheitlicht die Schreibweise.
func NormalizeRecoveryCode(code string) string {
	code = strings.ToLower(strings.TrimSpace(code))
	code = strings.NewReplacer("-", "", " ", "").Replace(code)
	return code
}

// LooksLikeRecoveryCode unterscheidet Wiederherstellungscodes (12 Zeichen) von TOTP-Codes (6 Ziffern).
func LooksLikeRecoveryCode(code string) bool { return len(NormalizeRecoveryCode(code)) == 12 }

func hashRecoveryCode(normalized string) string {
	sum := sha256.Sum256([]byte("autocert-recovery-v1:" + normalized))
	return hex.EncodeToString(sum[:])
}

// ConsumeRecoveryCode prüft den Code zeitkonstant gegen alle Hashes und liefert die Restliste ohne den verbrauchten Code.
func ConsumeRecoveryCode(code string, hashes []string) (remaining []string, ok bool) {
	want := hashRecoveryCode(NormalizeRecoveryCode(code))
	found := -1
	for i, h := range hashes {
		if subtle.ConstantTimeCompare([]byte(h), []byte(want)) == 1 {
			found = i
		}
	}
	if found < 0 {
		return hashes, false
	}
	remaining = append(append([]string{}, hashes[:found]...), hashes[found+1:]...)
	return remaining, true
}
