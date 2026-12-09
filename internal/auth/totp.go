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

// GenerateTOTPSecret creates a new RFC 6238 compatible 20-byte Base32 TOTP secret
// and the otpauth:// URI for authenticator apps (Microsoft Authenticator, Bitwarden, Google Authenticator).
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

// VerifyTOTP checks a 6-digit RFC 6238 TOTP code with a tolerance of +/- 1 time window (30s).
func VerifyTOTP(secretBase32, code string, now time.Time) bool {
	_, ok := VerifyTOTPStep(secretBase32, code, now)
	return ok
}

// VerifyTOTPStep works like VerifyTOTP and also returns the time step of the accepted code. The caller stores it
// and rejects codes with a step <= the last accepted one (protection against reuse/replay).
// The comparison runs in constant time.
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
	for offset := int64(-1); offset <= 1; offset++ { // check all windows, no early exit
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
