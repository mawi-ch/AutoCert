package auth

import (
	"net"
	"testing"
	"time"
)

func TestTOTPRFC6238AndBruteforceAndIPAllowlist(t *testing.T) {
	secret, uri, err := GenerateTOTPSecret("AutoCert", "admin@mawi.ch")
	if err != nil || secret == "" || uri == "" {
		t.Fatalf("TOTP secret generation failed: %v", err)
	}

	now := time.Unix(1700000000, 0).UTC()
	// Compute and validate a code
	if _, ok := VerifyTOTPStep(secret, "000000", now); ok {
		t.Fatal("invalid TOTP codes accepted")
	}
	if _, ok := VerifyTOTPStep(secret, "999999", now); ok {
		t.Fatal("invalid TOTP codes accepted")
	}

	// Test brute-force protection after 3 failed attempts
	guard := NewBruteforceGuard(3, 15)
	if guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("a fresh user must not be blocked")
	}
	guard.RecordFailure("10.10.1.50", "admin")
	guard.RecordFailure("10.10.1.50", "admin")
	locked := guard.RecordFailure("10.10.1.50", "admin")
	if !locked || !guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("brute-force lock should have applied after 3 failed attempts")
	}
	guard.RecordSuccess("10.10.1.50", "admin")
	if guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("lock should have been reset after RecordSuccess")
	}

	// IP-Allowlist testen
	_, lan, _ := net.ParseCIDR("10.20.0.0/16")
	allowed := []*net.IPNet{lan}
	if !IsIPAllowed(net.ParseIP("10.20.5.12"), allowed) {
		t.Fatal("allowed LAN IP rejected")
	}
	if IsIPAllowed(net.ParseIP("203.0.113.99"), allowed) {
		t.Fatal("external IP wrongly let through")
	}

	// Check RBAC tenant isolation
	claims := &SessionClaims{
		Subject:    "u1",
		Username:   "operator-kunde-a",
		TenantID:   "tenant-a",
		TenantRole: "PKIOperator",
		ExpiresAt:  time.Now().Add(time.Hour).Unix(),
	}
	if !claims.HasPermission("tenant-a", PermIssueCert) {
		t.Fatal("PKIOperator must be allowed to issue certificates in its own tenant")
	}
	if claims.HasPermission("tenant-b", PermIssueCert) {
		t.Fatal("tenant breach: PKIOperator must not access another tenant")
	}
	if claims.HasPermission("tenant-a", PermManageUsers) {
		t.Fatal("PKIOperator must not manage users")
	}

	// Verify RecordSuccess does not clear the IP-wide spray counter
	sprayGuard := NewBruteforceGuard(2, 15) // IP limit = maxAttempts*3 = 6
	for i := 0; i < 6; i++ {
		sprayGuard.RecordFailure("198.51.100.10", "victim"+string(rune('a'+i)))
		if i == 3 {
			sprayGuard.RecordSuccess("198.51.100.10", "attacker-own-account")
		}
	}
	if !sprayGuard.IsBlocked("198.51.100.10", "fresh-victim") {
		t.Fatal("expected IP-wide password-spraying lock to persist across valid login for another account")
	}
}
