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
		t.Fatalf("unerwartet: %v %d %d", err, len(plain), len(hashes))
	}
	rest, ok := ConsumeRecoveryCode(strings.ToUpper(plain[0]), hashes)
	if !ok || len(rest) != 9 {
		t.Fatalf("erster Einsatz muss gelingen (ok=%v rest=%d)", ok, len(rest))
	}
	if _, ok := ConsumeRecoveryCode(plain[0], rest); ok {
		t.Fatal("Recovery-Code darf nur einmal gelten")
	}
	if _, ok := ConsumeRecoveryCode("aaaa-bbbb-cccc", rest); ok {
		t.Fatal("falscher Code akzeptiert")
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
		t.Fatal("gültiger Code abgelehnt")
	}
	if _, ok := VerifyTOTPStep(secret, "000000", now); ok && code != "000000" {
		t.Fatal("falscher Code akzeptiert")
	}
}

func TestRestrictedPathAllowed(t *testing.T) {
	if !RestrictedPathAllowed("POST", "/api/v1/auth/change-password") || !RestrictedPathAllowed("GET", "/api/v1/auth/me") {
		t.Fatal("Behebungs-Endpunkte müssen erlaubt sein")
	}
	if RestrictedPathAllowed("GET", "/api/v1/certificates") || RestrictedPathAllowed("POST", "/api/v1/auth/mfa/disable") {
		t.Fatal("sonstige Endpunkte müssen gesperrt sein")
	}
}

func TestBruteforceTiers(t *testing.T) {
	g := NewBruteforceGuard(3, 5)
	for i := 0; i < 3; i++ {
		g.RecordFailure("10.0.0.1", "alice")
	}
	if !g.IsBlocked("10.0.0.1", "alice") {
		t.Fatal("Kombination IP+Benutzer nach 3 Fehlversuchen gesperrt erwartet")
	}
	if g.IsBlocked("10.0.0.2", "bob") {
		t.Fatal("unbeteiligter Benutzer darf nicht gesperrt sein")
	}
	g.RecordSuccess("10.0.0.1", "alice")
	if g.IsBlocked("10.0.0.1", "alice") {
		t.Fatal("Erfolg muss Sperre aufheben")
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
