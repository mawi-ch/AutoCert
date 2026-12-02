package api

import (
	"net"
	"net/http"
	"strings"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	"github.com/mawi-ch/AutoCert/internal/store"
)

func (p *Platform) withAuth(requiredPerm auth.Permission, next func(http.ResponseWriter, *http.Request, *auth.SessionClaims, store.AccessScope)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(hdr, "Bearer ") {
			p.fail(w, r, http.StatusUnauthorized, "msg.api.token_required")
			return
		}
		claims, err := p.Auth.VerifyToken(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil {
			p.failErr(w, r, http.StatusUnauthorized, err)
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

func (p *Platform) dynamicIPAllowlistMiddleware(listenerKey string, next http.Handler) http.Handler {
	// Rate-Limit pro Quelladresse und Listener. Er greift NACH der IP-ACL (gesperrte Adressen verbrauchen kein Token).
	// CRL/OCSP wird oft von wenigen Proxy-/NAT-Adressen für viele Clients abgefragt und erhält ein höheres Kontingent.
	mult := 1.0
	if listenerKey == "crl" {
		mult = 4
	}
	next = auth.RateLimitMiddleware(p.rateLimiter(), listenerKey, mult, next)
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
				if parsed, err := config.ParseCIDRList(csv); err == nil {
					nets = parsed
				}
			}
		}
		if len(nets) == 0 && listenerKey == "admin" {
			nets = p.Cfg.AdminIPAllowlist
		}
		if len(nets) == 0 {
			next.ServeHTTP(w, r)
			return
		}
		auth.IPAllowlistMiddleware(nets, next).ServeHTTP(w, r)
	})
}

// withSession prüft nur die gültige Anmeldung (unabhängig davon, ob bereits ein Mandant ausgewählt ist),
// ideal für /api/v1/auth/me, Passwortwechsel, TOTP-MFA und globale Systeminfos.
func (p *Platform) withSession(next func(http.ResponseWriter, *http.Request, *auth.SessionClaims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		hdr := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(hdr, "Bearer ") {
			p.fail(w, r, http.StatusUnauthorized, "msg.api.not_signed_in")
			return
		}
		claims, err := p.Auth.VerifyToken(strings.TrimPrefix(hdr, "Bearer "))
		if err != nil {
			p.fail(w, r, http.StatusUnauthorized, "msg.api.session_expired_relogin")
			return
		}
		next(w, r, claims)
	}
}
