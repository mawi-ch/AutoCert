package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// GenerateTOTPSecret erzeugt ein neues RFC-6238-kompatibles 20-Byte Base32-TOTP-Geheimnis
// sowie die otpauth://-URI für Authenticator-Apps (Microsoft Authenticator, Bitwarden, Google Authenticator).
func GenerateTOTPSecret(issuer, accountName string) (secretBase32 string, otpauthURI string, err error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	secret := strings.TrimRight(base32.StdEncoding.EncodeToString(raw), "=")
	u := fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer),
		url.PathEscape(accountName),
		secret,
		url.QueryEscape(issuer),
	)
	return secret, u, nil
}

// VerifyTOTP prüft einen 6-stelligen RFC-6238-TOTP-Code mit +/- 1 Zeitfenster Toleranz (30s).
func VerifyTOTP(secretBase32, code string, now time.Time) bool {
	_, ok := VerifyTOTPStep(secretBase32, code, now)
	return ok
}

// VerifyTOTPStep wie VerifyTOTP, liefert zusätzlich den Zeitschritt des akzeptierten Codes. Der Aufrufer speichert ihn
// und lehnt Codes mit einem Schritt <= dem zuletzt akzeptierten ab (Schutz vor Wiederverwendung/Replay).
// Der Vergleich erfolgt zeitkonstant.
func VerifyTOTPStep(secretBase32, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return 0, false
	}
	normalized := strings.ToUpper(strings.TrimSpace(secretBase32))
	if rem := len(normalized) % 8; rem != 0 {
		normalized += strings.Repeat("=", 8-rem)
	}
	key, err := base32.StdEncoding.DecodeString(normalized)
	if err != nil {
		return 0, false
	}

	step := now.UTC().Unix() / 30
	matched := int64(-1)
	for offset := int64(-1); offset <= 1; offset++ { // alle Fenster prüfen, kein vorzeitiger Abbruch
		if subtle.ConstantTimeCompare([]byte(computeHOTP(key, uint64(step+offset))), []byte(code)) == 1 {
			matched = step + offset
		}
	}
	return matched, matched >= 0
}

func computeHOTP(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp)
}
