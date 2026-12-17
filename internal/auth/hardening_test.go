package auth

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestRecoveryCodesOneTime(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes()
	if err != nil || len(plain) != 10 || len(hashes) != 10 {
		t.Fatalf("unexpected: %v %d %d", err, len(plain), len(hashes))
	}
	rest, ok := ConsumeRecoveryCode(strings.ToUpper(plain[0]), hashes)
	if !ok || len(rest) != 9 {
		t.Fatalf("first use must succeed (ok=%v rest=%d)", ok, len(rest))
	}
	if _, ok := ConsumeRecoveryCode(plain[0], rest); ok {
		t.Fatal("recovery code must work only once")
	}
	if _, ok := ConsumeRecoveryCode("aaaa-bbbb-cccc", rest); ok {
		t.Fatal("wrong code accepted")
	}
}

func TestTOTPStepIsMonotonic(t *testing.T) {
	secret, _, err := GenerateTOTPSecret("AutoCert", "u")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code := totpCodeAt(t, secret, now)
	step, ok := VerifyTOTPStep(secret, code, now)
	if !ok || step == 0 {
		t.Fatal("valid code rejected")
	}
	if _, ok := VerifyTOTPStep(secret, "000000", now); ok && code != "000000" {
		t.Fatal("wrong code accepted")
	}
}

func TestRestrictedPathAllowed(t *testing.T) {
	if !RestrictedPathAllowed("POST", "/api/v1/auth/change-password") || !RestrictedPathAllowed("GET", "/api/v1/auth/me") {
		t.Fatal("remediation endpoints must be allowed")
	}
	if RestrictedPathAllowed("GET", "/api/v1/certificates") || RestrictedPathAllowed("POST", "/api/v1/auth/mfa/disable") {
		t.Fatal("other endpoints must be blocked")
	}
}

func TestBruteforceTiers(t *testing.T) {
	g := NewBruteforceGuard(3, 5)
	for i := 0; i < 3; i++ {
		g.RecordFailure("10.0.0.1", "alice")
	}
	if !g.IsBlocked("10.0.0.1", "alice") {
		t.Fatal("expected IP+user to be locked after 3 failed attempts")
	}
	if g.IsBlocked("10.0.0.2", "bob") {
		t.Fatal("an uninvolved user must not be locked")
	}
	g.RecordSuccess("10.0.0.1", "alice")
	if g.IsBlocked("10.0.0.1", "alice") {
		t.Fatal("success must lift the lock")
	}
}

func totpCodeAt(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(secret))
	if err != nil {
		key, err = base32.StdEncoding.DecodeString(strings.ToUpper(secret))
		if err != nil {
			t.Fatal(err)
		}
	}
	return computeHOTP(key, uint64(at.UTC().Unix()/30))
}
