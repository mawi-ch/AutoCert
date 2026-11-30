package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// BruteforceGuard schützt Login- und Token-Endpunkte vor Credential-Stuffing und Bruteforce-Angriffen.
type BruteforceGuard struct {
	mu          sync.Mutex
	maxAttempts int
	lockoutDur  time.Duration
	buckets     map[string]*attemptBucket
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

// IsBlocked prüft, ob Quell-IP oder Benutzername aktuell wegen Fehlversuchen gesperrt ist.
func (g *BruteforceGuard) IsBlocked(sourceIP, username string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()
	if b, ok := g.buckets["ip:"+sourceIP]; ok && now.Before(b.lockedUntil) {
		return true
	}
	if username != "" {
		if b, ok := g.buckets["usr:"+strings.ToLower(username)]; ok && now.Before(b.lockedUntil) {
			return true
		}
	}
	return false
}

// RecordFailure registriert einen fehlgeschlagenen Anmeldeversuch und aktiviert bei Überschreitung die Sperre.
func (g *BruteforceGuard) RecordFailure(sourceIP, username string) (locked bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := time.Now()

	ipLocked := g.bumpLocked("ip:"+sourceIP, now)
	usrLocked := false
	if username != "" {
		usrLocked = g.bumpLocked("usr:"+strings.ToLower(username), now)
	}
	return ipLocked || usrLocked
}

// RecordSuccess setzt den Fehlerzähler nach erfolgreicher MFA-Anmeldung zurück.
func (g *BruteforceGuard) RecordSuccess(sourceIP, username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.buckets, "ip:"+sourceIP)
	if username != "" {
		delete(g.buckets, "usr:"+strings.ToLower(username))
	}
}

func (g *BruteforceGuard) bumpLocked(key string, now time.Time) bool {
	b, ok := g.buckets[key]
	if !ok || now.Sub(b.lastSeen) > g.lockoutDur {
		b = &attemptBucket{}
		g.buckets[key] = b
	}
	b.failures++
	b.lastSeen = now
	if b.failures >= g.maxAttempts {
		b.lockedUntil = now.Add(g.lockoutDur)
		return true
	}
	return false
}

// IPAllowlistMiddleware blockiert Zugriffe auf den Admin-Listener (:8443) von nicht freigeschalteten Quell-IPs.
func IPAllowlistMiddleware(allowed []*net.IPNet, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clientIP := ExtractRemoteIP(r)
		if !IsIPAllowed(clientIP, allowed) {
			http.Error(w, `{"error":"zugriff von dieser Quell-IP nicht freigeschaltet"}`, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware setzt strikte Browser-Sicherheitsheader (HSTS, CSP, Frame-Schutz).
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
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
