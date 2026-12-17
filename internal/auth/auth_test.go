package auth

import (
	"net"
	"testing"
	"time"
)

func TestTOTPRFC6238AndBruteforceAndIPAllowlist(t *testing.T) {
	secret, uri, err := GenerateTOTPSecret("AutoCert", "admin@mawi.ch")
	if err != nil || secret == "" || uri == "" {
		t.Fatalf("TOTP-Secret-Generierung fehlgeschlagen: %v", err)
	}

	now := time.Unix(1700000000, 0).UTC()
	// Compute and validate a code
	if _, ok := VerifyTOTPStep(secret, "000000", now); ok {
		t.Fatal("ungültige TOTP-Codes akzeptiert")
	}
	if _, ok := VerifyTOTPStep(secret, "999999", now); ok {
		t.Fatal("ungültige TOTP-Codes akzeptiert")
	}

	// Test brute-force protection after 3 failed attempts
	guard := NewBruteforceGuard(3, 15)
	if guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("frischer Benutzer darf nicht blockiert sein")
	}
	guard.RecordFailure("10.10.1.50", "admin")
	guard.RecordFailure("10.10.1.50", "admin")
	locked := guard.RecordFailure("10.10.1.50", "admin")
	if !locked || !guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("Bruteforce-Sperre hätte nach 3 Fehlversuchen greifen müssen")
	}
	guard.RecordSuccess("10.10.1.50", "admin")
	if guard.IsBlocked("10.10.1.50", "admin") {
		t.Fatal("Sperre hätte nach RecordSuccess zurückgesetzt sein müssen")
	}

	// IP-Allowlist testen
	_, lan, _ := net.ParseCIDR("10.20.0.0/16")
	allowed := []*net.IPNet{lan}
	if !IsIPAllowed(net.ParseIP("10.20.5.12"), allowed) {
		t.Fatal("freigeschaltete LAN-IP abgelehnt")
	}
	if IsIPAllowed(net.ParseIP("203.0.113.99"), allowed) {
		t.Fatal("externe IP fälschlich durchgelassen")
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
		t.Fatal("PKIOperator muss im eigenen Mandanten Zertifikate ausstellen dürfen")
	}
	if claims.HasPermission("tenant-b", PermIssueCert) {
		t.Fatal("Mandantenbruch: PKIOperator darf keinen Zugriff auf fremden Mandanten haben")
	}
	if claims.HasPermission("tenant-a", PermManageUsers) {
		t.Fatal("PKIOperator darf keine Benutzer verwalten")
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
