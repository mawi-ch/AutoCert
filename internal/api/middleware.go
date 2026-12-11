package api

import (
	"log"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func parseBearerToken(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 7 || !strings.EqualFold(hdr[:7], "bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(hdr[7:])
	return tok, tok != ""
}

func (p *Platform) withAuth(requiredPerm auth.Permission, next func(http.ResponseWriter, *http.Request, *auth.SessionClaims, store.AccessScope)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := parseBearerToken(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="AutoCert"`)
			p.fail(w, r, http.StatusUnauthorized, "msg.api.token_required")
			return
		}
		claims, err := p.Auth.VerifyToken(tok)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="AutoCert"`)
			p.failErr(w, r, http.StatusUnauthorized, err)
			return
		}
		if p.restricted(w, r, claims) {
			return
		}
		reqTenant := strings.TrimSpace(r.Header.Get("X-Tenant-ID"))
		scope := claims.Scope(reqTenant)
		if !claims.HasPermission(scope.TenantID, requiredPerm) {
			p.fail(w, r, http.StatusForbidden, "msg.api.rbac_forbidden")
			return
		}
		next(w, r, claims, scope)
	}
}

type cidrCache struct {
	mu       sync.RWMutex
	hasValue bool
	lastCSV  string
	lastNets []*net.IPNet
	lastErr  error
}

func (c *cidrCache) parse(csv string) ([]*net.IPNet, error) {
	c.mu.RLock()
	if c.hasValue && c.lastCSV == csv {
		nets, err := c.lastNets, c.lastErr
		c.mu.RUnlock()
		return nets, err
	}
	c.mu.RUnlock()

	parsed, err := config.ParseCIDRList(csv)
	c.mu.Lock()
	c.hasValue = true
	c.lastCSV = csv
	c.lastNets = parsed
	c.lastErr = err
	c.mu.Unlock()
	return parsed, err
}

func nosniffMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func (p *Platform) dynamicIPAllowlistMiddleware(listenerKey string, next http.Handler) http.Handler {
	// Rate limit per source address and listener. It applies AFTER the IP ACL (blocked addresses use no token).
	// CRL/OCSP is often queried by a few proxy/NAT addresses for many clients and gets a higher quota.
	mult := 1.0
	if listenerKey == "crl" {
		mult = 4
	}
	var nonceFn func() string
	if listenerKey == "acme" && p.ACMEServer != nil {
		nonceFn = p.ACMEServer.IssueNonce
	}
	next = auth.RateLimitMiddlewareWithNonce(p.rateLimiter(), listenerKey, mult, nonceFn, next)
	cache := &cidrCache{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var nets []*net.IPNet
		if p.Repo != nil {
			s := p.Repo.GetSystemSettings(p.defaultSystemSettings())
			var csv string
			switch listenerKey {
			case "admin":
				csv = s.AdminIPAllowlistCSV
			case "acme":
				csv = s.ACMEIPAllowlistCSV
			case "winca":
				csv = s.WinCAIPAllowlistCSV
			case "agent":
				csv = s.AgentIPAllowlistCSV
			case "crl":
				csv = s.CRLIPAllowlistCSV
			}
			if strings.TrimSpace(csv) != "" {
				parsed, err := cache.parse(csv)
				if err != nil {
					log.Printf("[ACL] invalid IP allowlist for listener %s (fail-closed): %v", listenerKey, err)
					http.Error(w, "access denied by invalid IP allowlist", http.StatusForbidden)
					return
				}
				nets = parsed
			}
		}
		if len(nets) == 0 && listenerKey == "admin" {
			p.cfgMu.RLock()
			if p.Cfg != nil {
				nets = p.Cfg.AdminIPAllowlist
			}
			p.cfgMu.RUnlock()
		}
		if len(nets) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		auth.IPAllowlistMiddleware(nets, next).ServeHTTP(w, r)
	})
}

// withSession only checks for a valid sign-in (regardless of whether a tenant is already selected),
// ideal for /api/v1/auth/me, password change, TOTP MFA and global system info.
func (p *Platform) withSession(next func(http.ResponseWriter, *http.Request, *auth.SessionClaims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := parseBearerToken(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="AutoCert"`)
			p.fail(w, r, http.StatusUnauthorized, "msg.api.not_signed_in")
			return
		}
		claims, err := p.Auth.VerifyToken(tok)
		if err != nil {
			w.Header().Set("WWW-Authenticate", `Bearer realm="AutoCert"`)
			p.fail(w, r, http.StatusUnauthorized, "msg.api.session_expired_relogin")
			return
		}
		if p.restricted(w, r, claims) {
			return
		}
		next(w, r, claims)
	}
}

// restricted blocks accounts with an enforced password change or enforced MFA setup for all endpoints
// except those needed to resolve it. Returns true if the request was rejected.
func (p *Platform) restricted(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) bool {
	if claims.Restriction == "" || auth.RestrictedPathAllowed(r.Method, r.URL.Path) {
		return false
	}
	key := "msg.auth.restricted_mfa_setup"
	if claims.Restriction == "password_change" {
		key = "msg.auth.restricted_password_change"
	}
	p.fail(w, r, http.StatusForbidden, key)
	return true
}
