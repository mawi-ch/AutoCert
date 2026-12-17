package auth

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRateLimiterBurstThenBlockAndPerClientIsolation(t *testing.T) {
	l := NewRateLimiter(10) // Burst = 30 (3 x RPS), Dauerlast 10/s
	allowed := 0
	for i := 0; i < 100; i++ {
		if l.Allow("a", 1) {
			allowed++
		}
	}
	if allowed < 28 || allowed > 33 {
		t.Fatalf("expected ~30 allowed requests in the burst, got %d", allowed)
	}
	if !l.Allow("b", 1) {
		t.Fatal("another client must not be affected by one client's limit")
	}
	// With a higher multiplier (CRL/OCSP behind NAT) considerably more is allowed
	big := 0
	for i := 0; i < 200; i++ {
		if l.Allow("crl", 4) {
			big++
		}
	}
	if big < 115 {
		t.Fatalf("multiplier 4 must allow a burst of ~120, got %d", big)
	}
	// Refill
	time.Sleep(250 * time.Millisecond) // 10/s -> ~2 Tokens
	if !l.Allow("a", 1) {
		t.Fatal("after a short wait a token must be available again")
	}
	// change at runtime
	l.SetRate(1)
	if burstFor(l.rps) != 20 {
		t.Fatalf("expected a minimum burst of 20, is %v", burstFor(l.rps))
	}
}

func TestRateLimitMiddlewareReturns429WithRetryAfterAndIPv6Prefix(t *testing.T) {
	l := NewRateLimiter(1)
	h := RateLimitMiddlewareWithNonce(l, "admin", 1, nil, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	var last *httptest.ResponseRecorder
	for i := 0; i < 40; i++ {
		last = httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "10.1.2.3:5555"
		h.ServeHTTP(last, req)
	}
	if last.Code != http.StatusTooManyRequests || last.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 + Retry-After, got %d", last.Code)
	}
	acme := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/acme/sub/new-order", nil)
	req.RemoteAddr = "10.1.2.3:5555"
	h.ServeHTTP(acme, req)
	if acme.Code != http.StatusTooManyRequests || acme.Header().Get("Content-Type") != "application/problem+json" ||
		!strings.Contains(acme.Body.String(), "urn:ietf:params:acme:error:rateLimited") {
		t.Errorf("ACME: expected rateLimited problem, got %d %s", acme.Code, acme.Body.String())
	}

	// Two addresses in the same /64 share one quota (otherwise an attacker rotates within their prefix)
	a := httptest.NewRequest("GET", "/", nil)
	a.RemoteAddr = "[2001:db8:1:2::1]:1000"
	b := httptest.NewRequest("GET", "/", nil)
	b.RemoteAddr = "[2001:db8:1:2:ffff::9]:1000"
	if clientKey(a) != clientKey(b) {
		t.Fatalf("IPv6 addresses in the same /64 must share a key: %s vs %s", clientKey(a), clientKey(b))
	}
}

func TestBruteforceGuardGroupsIPv6By64(t *testing.T) {
	g := NewBruteforceGuard(3, 15)
	for i := 0; i < 3; i++ {
		g.RecordFailure("2001:db8:1:2::"+strconv.Itoa(i+1), "alice")
	}
	if !g.IsBlocked("2001:db8:1:2:ffff::9", "alice") {
		t.Fatal("rotating addresses within one /64 must not escape the lockout")
	}
	if g.IsBlocked("2001:db8:1:3::1", "alice") {
		t.Fatal("another /64 must not be locked by the user+IP counter")
	}
}

func TestPasswordConfirmLockoutIsSeparateFromLogin(t *testing.T) {
	g := NewBruteforceGuard(3, 15)
	keys := PasswordConfirmKeys("10.0.0.5", "user-1")
	for i := 0; i < 3; i++ {
		g.RecordFailureKeys(keys...)
	}
	if !g.IsBlockedKeys(keys...) {
		t.Fatal("password confirmation must be locked after 3 failed attempts")
	}
	if g.IsBlocked("10.0.0.5", "admin") || g.IsBlocked("10.0.0.5", "user-1") {
		t.Fatal("the password confirmation lock must not block login")
	}
	g.ResetKeys(keys...)
	if g.IsBlockedKeys(keys...) {
		t.Fatal("reset must lift the lock")
	}
	g.SetLimits(10, 1)
	for i := 0; i < 5; i++ {
		g.RecordFailureKeys(keys...)
	}
	if g.IsBlockedKeys(keys...) {
		t.Fatal("after SetLimits(10), 5 failed attempts must not lock yet")
	}
}
