package auth

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// RateLimiter limits requests per source address (token bucket). The rate can be changed at runtime
// so the system setting "Rate limit (RPS)" applies without a restart.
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

// SetRate sets the allowed sustained load in requests per second and source address (<= 0 = default).
func (l *RateLimiter) SetRate(rps int) {
	if rps <= 0 {
		rps = defaultRateLimitRPS
	}
	l.mu.Lock()
	l.rps = float64(rps)
	l.mu.Unlock()
}

// burstFor allows short peaks (e.g. the parallel API calls while loading the web UI).
func burstFor(rps float64) float64 {
	if b := rps * 3; b > 20 {
		return b
	}
	return 20
}

// Allow consumes a token for key. mult scales rate and burst (e.g. for services behind NAT/proxy).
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

// sweepLocked removes idle entries so the table does not grow without limit.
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

// clientKey is the rate-limit key of the request's source address (see SourceKey).
func clientKey(r *http.Request) string {
	ip := ExtractRemoteIP(r)
	if ip == nil {
		return r.RemoteAddr
	}
	return SourceKey(ip.String())
}

// SourceKey is the counter key of a source address: IPv4 as is, IPv6 grouped by its /64 prefix (otherwise a client
// with a /64 trivially bypasses per-address limits). Unparsable input is returned unchanged.
func SourceKey(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return v4.String()
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}

// RateLimitMiddlewareWithNonce answers violations with HTTP 429 (the source address comes exclusively from the
// TCP connection, no X-Forwarded-For, so the client cannot forge it) and, when nonceFn is provided for /acme/,
// emits a Replay-Nonce header per RFC 8555 §6.5/§6.7.
func RateLimitMiddlewareWithNonce(l *RateLimiter, listener string, mult float64, nonceFn func() string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.Allow(listener+"|"+clientKey(r), mult) {
			w.Header().Set("Retry-After", "1")
			if strings.HasPrefix(r.URL.Path, "/acme/") {
				if nonceFn != nil {
					if n := nonceFn(); n != "" {
						w.Header().Set("Replay-Nonce", n)
					}
				}
				w.Header().Set("Cache-Control", "no-store")
				// ACME clients expect a problem document and then wait according to Retry-After (RFC 8555 §6.6/§6.7).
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
