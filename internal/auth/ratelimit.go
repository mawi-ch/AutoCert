package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// RateLimiter begrenzt Anfragen pro Quelladresse (Token-Bucket). Die Rate ist zur Laufzeit änderbar,
// damit die Systemeinstellung "Rate-Limit (RPS)" ohne Neustart wirkt.
type RateLimiter struct {
	mu        sync.Mutex
	rps       float64
	buckets   map[string]*tokenBucket
	lastSweep time.Time
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

const (
	defaultRateLimitRPS = 15
	maxTrackedClients   = 100000
)

func NewRateLimiter(rps int) *RateLimiter {
	l := &RateLimiter{buckets: make(map[string]*tokenBucket)}
	l.SetRate(rps)
	return l
}

// SetRate setzt die erlaubte Dauerlast in Anfragen pro Sekunde und Quelladresse (<= 0 = Standardwert).
func (l *RateLimiter) SetRate(rps int) {
	if rps <= 0 {
		rps = defaultRateLimitRPS
	}
	l.mu.Lock()
	l.rps = float64(rps)
	l.mu.Unlock()
}

// burstFor erlaubt kurze Spitzen (z. B. die parallelen API-Aufrufe beim Laden der Web-UI).
func burstFor(rps float64) float64 {
	if b := rps * 3; b > 20 {
		return b
	}
	return 20
}

// Allow verbraucht ein Token für key. mult skaliert Rate und Burst (z. B. für Dienste hinter NAT/Proxy).
func (l *RateLimiter) Allow(key string, mult float64) bool {
	if mult <= 0 {
		mult = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	l.sweepLocked(now)

	rate := l.rps * mult
	burst := burstFor(l.rps) * mult
	b, ok := l.buckets[key]
	if !ok {
		b = &tokenBucket{tokens: burst, last: now}
		l.buckets[key] = b
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > burst {
		b.tokens = burst
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweepLocked entfernt ruhende Einträge, damit die Tabelle nicht unbegrenzt wächst.
func (l *RateLimiter) sweepLocked(now time.Time) {
	if now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	for k, b := range l.buckets {
		if now.Sub(b.last) > 2*time.Minute {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) > maxTrackedClients {
		l.buckets = make(map[string]*tokenBucket)
	}
}

// clientKey fasst IPv6-Adressen auf ihr /64-Präfix zusammen (sonst umgeht ein Angreifer das Limit trivial).
func clientKey(r *http.Request) string {
	ip := ExtractRemoteIP(r)
	if ip == nil {
		return r.RemoteAddr
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String()
}

// RateLimitMiddleware beantwortet Überschreitungen mit HTTP 429. Die Quelladresse stammt ausschliesslich aus der
// TCP-Verbindung (kein X-Forwarded-For), kann also nicht vom Client gefälscht werden.
func RateLimitMiddleware(l *RateLimiter, listener string, mult float64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(listener+"|"+clientKey(r), mult) {
			w.Header().Set("Retry-After", "1")
			if strings.HasPrefix(r.URL.Path, "/acme/") {
				// ACME-Clients erwarten ein Problem-Dokument und warten dann gemäss Retry-After (RFC 8555 §6.6/§6.7).
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many requests","status":429}`))
				return
			}
			writeLocalizedError(w, r, http.StatusTooManyRequests, "msg.auth.rate_limited")
			return
		}
		next.ServeHTTP(w, r)
	})
}
