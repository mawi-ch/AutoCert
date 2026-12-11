package auth

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
)

// BruteforceGuard protects login and token endpoints against credential stuffing and brute-force attacks.
type BruteforceGuard struct {
	mu          sync.Mutex
	maxAttempts int
	lockoutDur  time.Duration
	buckets     map[string]*attemptBucket
	lastSweep   time.Time
}

// SetLimits applies changed system settings without a restart.
func (g *BruteforceGuard) SetLimits(maxAttempts, lockoutMinutes int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if maxAttempts > 0 {
		g.maxAttempts = maxAttempts
	}
	if lockoutMinutes > 0 {
		g.lockoutDur = time.Duration(lockoutMinutes) * time.Minute
	}
}

// PasswordConfirmKeys returns the counter keys for endpoints that ask for the password again within an existing
// session (change password, disable MFA). They are deliberately separate from the login counters:
// an attacker with a stolen token can block these actions this way, but not the account's login.
func PasswordConfirmKeys(sourceIP, userID string) []string {
	return []string{"pwd-ip:" + sourceIP, "pwd-usr:" + userID}
}

// IsBlockedKeys checks arbitrary counter keys.
func (g *BruteforceGuard) IsBlockedKeys(keys ...string) bool {
	return g.RetryAfterKeys(keys...) > 0
}

// RetryAfterKeys returns remaining lockout seconds across the given counter keys (0 if not blocked).
func (g *BruteforceGuard) RetryAfterKeys(keys ...string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	maxRem := 0
	for _, k := range keys {
		if b, ok := g.buckets[k]; ok && now.Before(b.lockedUntil) {
			secs := int(math.Ceil(b.lockedUntil.Sub(now).Seconds()))
			if secs < 1 {
				secs = 1
			}
			if secs > maxRem {
				maxRem = secs
			}
		}
	}
	return maxRem
}

// RetryAfter returns remaining lockout seconds for a login attempt (0 if not blocked).
func (g *BruteforceGuard) RetryAfter(sourceIP, username string) int {
	keys := []string{"ip:" + sourceIP}
	if username != "" {
		u := strings.ToLower(username)
		keys = append(keys, "usr:"+u, "usrip:"+u+"|"+sourceIP)
	}
	return g.RetryAfterKeys(keys...)
}

// RecordFailureKeys counts a failed attempt on all keys and reports whether this caused a block.
func (g *BruteforceGuard) RecordFailureKeys(keys ...string) (locked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	g.sweepLocked(now)
	for _, k := range keys {
		if g.bumpLocked(k, now, g.maxAttempts) {
			locked = true
		}
	}
	return locked
}

// ResetKeys resets the counters after a successful check.
func (g *BruteforceGuard) ResetKeys(keys ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, k := range keys {
		delete(g.buckets, k)
	}
}

// sweepLocked removes expired entries (otherwise the table grows with every foreign user name).
func (g *BruteforceGuard) sweepLocked(now time.Time) {
	if len(g.buckets) < 1000 || now.Sub(g.lastSweep) < time.Minute {
		return
	}
	g.lastSweep = now
	for k, b := range g.buckets {
		if now.After(b.lockedUntil) && now.Sub(b.lastSeen) > g.lockoutDur {
			delete(g.buckets, k)
		}
	}
}

type attemptBucket struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

func NewBruteforceGuard(maxAttempts int, lockoutMinutes int) *BruteforceGuard {
	if maxAttempts <= 0 {
		maxAttempts = 5
	}
	if lockoutMinutes <= 0 {
		lockoutMinutes = 15
	}
	return &BruteforceGuard{
		maxAttempts: maxAttempts,
		lockoutDur:  time.Duration(lockoutMinutes) * time.Minute,
		buckets:     make(map[string]*attemptBucket),
	}
}

// IsBlocked checks whether the combination of user and source IP, the source IP as a whole or the user across many
// sources is blocked because of failed attempts.
func (g *BruteforceGuard) IsBlocked(sourceIP, username string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	keys := []string{"ip:" + sourceIP}
	if username != "" {
		u := strings.ToLower(username)
		keys = append(keys, "usr:"+u, "usrip:"+u+"|"+sourceIP)
	}
	for _, k := range keys {
		if b, ok := g.buckets[k]; ok && now.Before(b.lockedUntil) {
			return true
		}
	}
	return false
}

// RecordFailure registers a failed sign-in attempt and activates the block when the limit is exceeded.
func (g *BruteforceGuard) RecordFailure(sourceIP, username string) (locked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	g.sweepLocked(now)

	// Staggered thresholds: whoever merely guesses wrong blocks themselves (user+IP). A stranger from the network cannot
	// block the real user's account with a few attempts – that takes many failed attempts from
	// distributed sources (high account threshold), and a single source blocks itself when guessing broadly (IP threshold).
	locked = g.bumpLocked("ip:"+sourceIP, now, g.maxAttempts*3)
	if username != "" {
		u := strings.ToLower(username)
		if g.bumpLocked("usrip:"+u+"|"+sourceIP, now, g.maxAttempts) {
			locked = true
		}
		if g.bumpLocked("usr:"+u, now, g.maxAttempts*6) {
			locked = true
		}
	}
	return locked
}

// RecordSuccess resets the per-user and user+IP failure counters after a successful sign-in.
// The IP-wide spray counter is intentionally preserved so attackers cannot reset it with one valid account.
func (g *BruteforceGuard) RecordSuccess(sourceIP, username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if username != "" {
		u := strings.ToLower(username)
		delete(g.buckets, "usr:"+u)
		delete(g.buckets, "usrip:"+u+"|"+sourceIP)
	}
}

func (g *BruteforceGuard) bumpLocked(key string, now time.Time, limit int) bool {
	b, ok := g.buckets[key]
	if !ok || now.Sub(b.lastSeen) > g.lockoutDur {
		b = &attemptBucket{}
		g.buckets[key] = b
	}
	b.failures++
	b.lastSeen = now
	if b.failures >= limit {
		b.lockedUntil = now.Add(g.lockoutDur)
		return true
	}
	return false
}

// IPAllowlistMiddleware blocks access to the admin listener (:8443) from source IPs that are not allowed.
func IPAllowlistMiddleware(allowed []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := ExtractRemoteIP(r)
		if !IsIPAllowed(clientIP, allowed) {
			writeLocalizedError(w, r, http.StatusForbidden, "msg.auth.ip_not_allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware sets strict browser security headers (HSTS, CSP, frame protection).
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return SecurityHeadersMiddlewareWithOptions(nil, next)
}

// SecurityHeadersMiddlewareWithOptions sets browser security headers with optional dynamic HSTS includeSubDomains control.
func SecurityHeadersMiddlewareWithOptions(includeSubDomains func() bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		hsts := "max-age=63072000"
		if includeSubDomains == nil || includeSubDomains() {
			hsts += "; includeSubDomains"
		}
		h.Set("Strict-Transport-Security", hsts)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		next.ServeHTTP(w, r)
	})
}

func ExtractRemoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(strings.TrimSpace(host))
}

func IsIPAllowed(ip net.IP, allowed []*net.IPNet) bool {
	if len(allowed) == 0 {
		return true
	}
	if ip == nil {
		return false
	}
	for _, cidr := range allowed {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// writeLocalizedError answers middleware rejections as JSON in the caller's language (Accept-Language).
func writeLocalizedError(w http.ResponseWriter, r *http.Request, status int, key string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": i18n.T(i18n.FromRequest(r), key), "code": key})
}
