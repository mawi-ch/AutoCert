package api

import (
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/store"
)

const ssoStateCookieName = "autocert_sso_state"

// --- Single sign-on (AD LDAPS & Entra ID) ---

func (p *Platform) handlePublicSSOProviders(w http.ResponseWriter, _ *http.Request) {
	cfg := p.Repo.GetSSOConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ad_enabled":       cfg.ADEnabled,
		"ad_domain_suffix": cfg.ADDomainSuffix,
		"entra_enabled":    cfg.EntraEnabled,
	})
}

func (p *Platform) handleEntraLoginURL(w http.ResponseWriter, r *http.Request) {
	u, err := p.Auth.EntraLoginURL(p.Repo.GetSSOConfig())
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	if parsed, pErr := url.Parse(u); pErr == nil {
		if state := parsed.Query().Get("state"); state != "" {
			http.SetCookie(w, &http.Cookie{
				Name:     ssoStateCookieName,
				Value:    state,
				Path:     "/api/v1/auth/entra/callback",
				HttpOnly: true,
				Secure:   true,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   600,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]string{"auth_url": u})
}

// handleEntraCallback is the redirect URI of the Entra app. The session token is never in the URL:
// the UI only receives a one-time code (#/sso/<code>) and exchanges it via POST.
func (p *Platform) handleEntraCallback(w http.ResponseWriter, r *http.Request) {
	ip := auth.ExtractRemoteIP(r).String()
	q := r.URL.Query()
	state := q.Get("state")
	cookie, cErr := r.Cookie(ssoStateCookieName)
	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/entra/callback",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	if cErr != nil || cookie.Value == "" || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		if p.auditUnauthAllowed("sso", ip) {
			p.Audit.Record("", "", ip, "auth.login_failed", "user", "", map[string]string{"source": "entra", "reason": "state_cookie_mismatch"})
			p.Repo.SyncAudit()
		}
		http.Redirect(w, r, "/#/sso/error", http.StatusFound)
		return
	}
	if oauthErr := q.Get("error"); oauthErr != "" {
		if p.auditUnauthAllowed("sso", ip) {
			p.Audit.Record("", "", ip, "auth.login_failed", "user", "", map[string]string{"source": "entra", "reason": oauthErr})
			p.Repo.SyncAudit()
		}
		http.Redirect(w, r, "/#/sso/error", http.StatusFound)
		return
	}
	code, user, err := p.Auth.EntraCallback(r.Context(), p.Repo.GetSSOConfig(), state, q.Get("code"))
	if err != nil {
		if p.auditUnauthAllowed("sso", ip) {
			p.Audit.Record("", user, ip, "auth.login_failed", "user", user, map[string]string{"source": "entra", "reason": err.Error()})
			p.Repo.SyncAudit()
		}
		http.Redirect(w, r, "/#/sso/error", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/#/sso/"+code, http.StatusFound)
}

func (p *Platform) handleSSOExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	claims, token, err := p.Auth.RedeemSSOCode(req.Code)
	if err != nil {
		p.failErr(w, r, http.StatusUnauthorized, err)
		return
	}
	p.Audit.Record(claims.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "auth.login_success", "user", claims.Subject, map[string]string{"source": "entra"})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "claims": claims})
}

func (p *Platform) handleGetSSOConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.sso_view_superadmin_only")
		return
	}
	cfg := p.Repo.GetSSOConfig()
	masked := *cfg
	if masked.EntraClientSecret != "" {
		masked.EntraClientSecret = "••••••••"
	}
	masked.EntraClientSecretSealed = nil
	writeJSON(w, http.StatusOK, masked)
}

func (p *Platform) handleSaveSSOConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.sso_configure_superadmin_only")
		return
	}
	var req store.SSOProviderConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	existing := p.Repo.GetSSOConfig()
	if req.EntraClientSecret == "••••••••" && existing != nil {
		req.EntraClientSecret = existing.EntraClientSecret
	}
	scope := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	if err := p.Repo.SaveSSOConfig(scope, &req); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Audit.Record("", claims.Username, r.RemoteAddr, "auth.sso_configured", "sso_config", "global", map[string]bool{
		"ad_enabled":    req.ADEnabled,
		"entra_enabled": req.EntraEnabled,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (p *Platform) handleTestADLDAPS(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.superadmin_only")
		return
	}
	var req struct {
		LDAPSHostPort   string `json:"ldaps_host_port"`
		Username        string `json:"username"`
		Password        string `json:"password"`
		InsecureSkipTLS bool   `json:"insecure_skip_tls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	host, _, _ := net.SplitHostPort(req.LDAPSHostPort)
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: req.InsecureSkipTLS,
	}
	if err := p.Auth.AuthenticateADLDAPS(r.Context(), req.LDAPSHostPort, req.Username, req.Password, tlsCfg); err != nil {
		p.failErr(w, r, http.StatusBadGateway, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": msg(r, "msg.api.ad_bind_ok")})
}
