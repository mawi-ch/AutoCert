package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	acrypto "github.com/mawi-ch/AutoCert/internal/crypto"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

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

// verifyCurrentPassword prüft das Passwort für sensible Aktionen in einer bestehenden Sitzung und schützt sie vor
// Durchprobieren (z. B. mit einem gestohlenen Token): nach zu vielen Fehlversuchen wird die Aktion gesperrt
// (HTTP 429), ohne das normale Login des Kontos zu blockieren. Bei false hat die Funktion bereits geantwortet.
func (p *Platform) verifyCurrentPassword(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, u *store.User, password, failAction, failKey string) bool {
	ip := auth.ExtractRemoteIP(r).String()
	keys := auth.PasswordConfirmKeys(ip, u.ID)
	if p.Bruteforce.IsBlockedKeys(keys...) {
		p.Audit.Record(u.TenantID, claims.Username, ip, "auth.blocked_bruteforce", "user", u.ID, map[string]string{"scope": "password_confirm"})
		p.fail(w, r, http.StatusTooManyRequests, "msg.api.action_locked")
		return false
	}
	if !acrypto.VerifyPassword(password, u.PasswordHash) {
		locked := p.Bruteforce.RecordFailureKeys(keys...)
		p.Audit.Record(u.TenantID, claims.Username, ip, failAction, "user", u.ID, map[string]bool{"locked": locked})
		p.Repo.SyncAudit()
		p.fail(w, r, http.StatusUnauthorized, failKey)
		return false
	}
	p.Bruteforce.ResetKeys(keys...)
	return true
}

// sessionTokenFields stellt nach sicherheitsrelevanten Kontoänderungen ein frisches Token für die aktuelle Sitzung aus
// (die Änderung entwertet alle bisherigen Tokens des Benutzers – auch das der aktuellen Sitzung).
func (p *Platform) sessionTokenFields(old *auth.SessionClaims) map[string]any {
	_, tok, err := p.Auth.ReissueSession(old)
	if err != nil {
		return map[string]any{}
	}
	return map[string]any{"token": tok}
}

// handleRefresh verlängert eine aktive Sitzung um die Idle-Zeit, höchstens bis zur absoluten Sitzungsgrenze.
func (p *Platform) handleRefresh(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	newClaims, tok, err := p.Auth.ReissueSession(claims)
	if err != nil {
		p.fail(w, r, http.StatusUnauthorized, "msg.api.session_expired_relogin")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "claims": newClaims})
}

// handleLogout sperrt das aktuelle Token serverseitig.
func (p *Platform) handleLogout(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	p.Auth.RevokeSession(claims)
	p.Audit.Record(claims.TenantID, claims.Username, auth.ExtractRemoteIP(r).String(), "auth.logout", "user", claims.Subject, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (p *Platform) handleAuthMe(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusUnauthorized, "msg.api.account_gone")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           u.ID,
		"username":     u.Username,
		"email":        u.Email,
		"tenant_id":    u.TenantID,
		"global_role":  u.GlobalRole,
		"tenant_role":  u.TenantRole,
		"auth_source":  u.AuthSource,
		"totp_enabled": u.TOTPEnabled,
		"expires_at":   claims.ExpiresAt,
	})
}

func (p *Platform) handleChangePassword(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil || u.AuthSource != "local" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.password_change_local_only")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "user.password_change_failed", "msg.api.current_password_wrong") {
		return
	}
	newHash, err := acrypto.HashPassword(req.NewPassword)
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	u.PasswordHash = newHash
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.password_changed", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["message"] = msg(r, "msg.api.password_changed")
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleMFASetup(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	secret, otpauthURI, err := auth.GenerateTOTPSecret("AutoCert", u.Username)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": otpauthURI,
	})
}

func (p *Platform) handleMFAEnable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		Secret string `json:"secret"`
		Code   string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
		return
	}
	if !auth.VerifyTOTP(req.Secret, req.Code, time.Now()) {
		p.fail(w, r, http.StatusBadRequest, "msg.api.totp_invalid")
		return
	}
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	sealed, err := p.Auth.SealUserTOTPSecret(u, req.Secret)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	u.TOTPSecretSealed = sealed
	u.TOTPEnabled = true
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_enabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = true
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleMFADisable(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	var req struct {
		CurrentPassword string `json:"current_password"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req)
	u, err := p.Repo.GetUserByID(claims.Subject)
	if err != nil {
		p.fail(w, r, http.StatusNotFound, "msg.api.user_not_found")
		return
	}
	if !p.verifyCurrentPassword(w, r, claims, u, req.CurrentPassword, "user.mfa_disable_failed", "msg.api.mfa_disable_password_wrong") {
		return
	}
	u.TOTPEnabled = false
	u.TOTPSecretSealed = nil
	if err := p.Repo.SaveUser(store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}, u); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Audit.Record(u.TenantID, claims.Username, r.RemoteAddr, "user.mfa_disabled", "user", u.ID, nil)
	p.Repo.SyncAudit()
	out := p.sessionTokenFields(claims)
	out["status"] = "ok"
	out["totp_enabled"] = false
	writeJSON(w, http.StatusOK, out)
}

func (p *Platform) handleSystemInfo(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	writeJSON(w, http.StatusOK, map[string]any{
		"version":               version.Version,
		"stage":                 version.Stage,
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"postgres_connected":    p.Repo.HasPostgres(),
		"storage_backend":       p.Repo.StorageBackend(),
		"is_superadmin":         claims.GlobalRole == "GlobalSuperAdmin",
		"modules": map[string]bool{
			"public_acme_enabled":  p.Repo.IsPublicACMEEnabled(),
			"internal_pki_enabled": p.Repo.IsInternalPKIEnabled(),
			"win_ca_enabled":       p.Repo.IsWinCAEnabled(),
		},
		"listeners": map[string]string{
			"admin_https":      p.Cfg.AdminListenAddr,
			"enroll_acme_mtls": p.Cfg.EnrollListenAddr,
			"crl_ocsp_http":    p.Cfg.CRLListenAddr,
			"win_ca_https":     p.Cfg.WinCAListenAddr,
			"agent_mtls":       p.Cfg.AgentListenAddr,
		},
	})
}

func (p *Platform) defaultSystemSettings() store.SystemRuntimeSettings {
	agentAddr := p.Cfg.AgentListenAddr
	if agentAddr == "" {
		agentAddr = ":8446"
	}
	return store.SystemRuntimeSettings{
		PublicACMEEnabled:        true,
		InternalPKIEnabled:       true,
		WinCAEnabled:             p.Cfg.WinCAEnabled,
		AdminListenAddr:          p.Cfg.AdminListenAddr,
		EnrollListenAddr:         p.Cfg.EnrollListenAddr,
		CRLListenAddr:            p.Cfg.CRLListenAddr,
		WinCAListenAddr:          p.Cfg.WinCAListenAddr,
		AgentListenAddr:          agentAddr,
		AdminIPAllowlistCSV:      config.DefaultRFC1918AllowlistCSV,
		ACMEIPAllowlistCSV:       config.DefaultRFC1918AllowlistCSV,
		WinCAIPAllowlistCSV:      config.DefaultRFC1918AllowlistCSV,
		AgentIPAllowlistCSV:      config.DefaultRFC1918AllowlistCSV,
		CRLIPAllowlistCSV:        "",
		BaseDomain:               p.Cfg.BaseDomain,
		PublicCRLBaseURL:         p.Cfg.PublicCRLBaseURL,
		RateLimitRPS:             p.Cfg.RateLimitRPS,
		BruteforceMaxAttempts:    p.Cfg.BruteforceMaxAttempts,
		BruteforceLockoutMinutes: p.Cfg.BruteforceLockoutMinutes,
		BackupScheduleHours:      p.Cfg.BackupScheduleHours,
		BackupRetentionDays:      p.Cfg.BackupRetentionDays,
	}
}

func (p *Platform) handleGetSystemSettings(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	// Globale Netzwerk-/Sicherheitseinstellungen (Listener, IP-ACLs, Limits) sind nichts für Mandanten-Rollen.
	if !claims.IsGlobal() {
		p.fail(w, r, http.StatusForbidden, "msg.api.settings_global_only")
		return
	}
	s := p.Repo.GetSystemSettings(p.defaultSystemSettings())
	writeJSON(w, http.StatusOK, s)
}

func (p *Platform) handleUpdateSystemSettings(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.settings_superadmin_only")
		return
	}
	var req store.SystemRuntimeSettings
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	for _, addr := range []string{req.AdminListenAddr, req.EnrollListenAddr, req.CRLListenAddr, req.WinCAListenAddr, req.AgentListenAddr} {
		if strings.TrimSpace(addr) == "" || !strings.Contains(addr, ":") {
			p.fail(w, r, http.StatusBadRequest, "msg.api.listener_addr_invalid")
			return
		}
	}
	adminNets, err := config.ParseCIDRList(req.AdminIPAllowlistCSV)
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.admin_acl_invalid", err)
		return
	}
	for _, csv := range []string{req.ACMEIPAllowlistCSV, req.WinCAIPAllowlistCSV, req.AgentIPAllowlistCSV, req.CRLIPAllowlistCSV} {
		if _, cErr := config.ParseCIDRList(csv); cErr != nil {
			p.fail(w, r, http.StatusBadRequest, "msg.api.listener_acl_invalid", cErr)
			return
		}
	}
	if len(adminNets) > 0 {
		callerIP := auth.ExtractRemoteIP(r)
		allowed := false
		for _, n := range adminNets {
			if n.Contains(callerIP) {
				allowed = true
				break
			}
		}
		if !allowed {
			p.fail(w, r, http.StatusConflict, "msg.api.self_lockout", callerIP.String())
			return
		}
		p.Cfg.AdminIPAllowlist = adminNets
	}
	if req.RateLimitRPS < 1 {
		req.RateLimitRPS = 15
	}
	if req.BruteforceMaxAttempts < 3 {
		req.BruteforceMaxAttempts = 5
	}
	if req.BruteforceLockoutMinutes < 1 {
		req.BruteforceLockoutMinutes = 15
	}
	if req.BackupScheduleHours < 1 {
		req.BackupScheduleHours = 24
	}
	if req.BackupRetentionDays < 1 {
		req.BackupRetentionDays = 30
	}

	prev := p.Repo.GetSystemSettings(p.defaultSystemSettings())
	restartRequired := prev.AdminListenAddr != req.AdminListenAddr ||
		prev.EnrollListenAddr != req.EnrollListenAddr ||
		prev.CRLListenAddr != req.CRLListenAddr ||
		prev.WinCAListenAddr != req.WinCAListenAddr ||
		prev.AgentListenAddr != req.AgentListenAddr

	super := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	if err := p.Repo.UpdateSystemSettings(super, req); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.Cfg.WinCAEnabled = req.WinCAEnabled
	p.Cfg.BaseDomain = strings.TrimSpace(req.BaseDomain)
	p.Cfg.PublicCRLBaseURL = strings.TrimSpace(req.PublicCRLBaseURL)
	if p.PKI != nil {
		p.PKI.SetPublicCRLBaseURL(p.Cfg.PublicCRLBaseURL)
	}
	p.Cfg.RateLimitRPS = req.RateLimitRPS
	p.Cfg.BruteforceMaxAttempts = req.BruteforceMaxAttempts
	p.Cfg.BruteforceLockoutMinutes = req.BruteforceLockoutMinutes
	p.Cfg.BackupScheduleHours = req.BackupScheduleHours
	p.Cfg.BackupRetentionDays = req.BackupRetentionDays
	// Rate-Limit und Bruteforce-Schutz wirken sofort (nicht erst nach einem Neustart).
	p.rateLimiter().SetRate(req.RateLimitRPS)
	if p.Bruteforce != nil {
		p.Bruteforce.SetLimits(req.BruteforceMaxAttempts, req.BruteforceLockoutMinutes)
	}

	p.Audit.Record("", claims.Username, r.RemoteAddr, "system.settings_updated", "system", "runtime_settings", map[string]any{
		"public_acme_enabled":  req.PublicACMEEnabled,
		"internal_pki_enabled": req.InternalPKIEnabled,
		"win_ca_enabled":       req.WinCAEnabled,
		"restart_required":     restartRequired,
	})
	p.Repo.SyncAudit()

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":         p.Repo.GetSystemSettings(p.defaultSystemSettings()),
		"restart_required": restartRequired,
	})
}

func (p *Platform) handleSchedulerStatus(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims) {
	if p.Scheduler == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "running": false})
		return
	}
	writeJSON(w, http.StatusOK, p.Scheduler.Status())
}

func (p *Platform) handleSchedulerRunNow(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.scheduler_run_superadmin_only")
		return
	}
	if p.Scheduler == nil {
		p.fail(w, r, http.StatusServiceUnavailable, "msg.api.scheduler_unavailable")
		return
	}
	st := p.Scheduler.RunOnce(r.Context())
	writeJSON(w, http.StatusOK, st)
}

func (p *Platform) handleToggleDBEncryption(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.encryption_toggle_superadmin_only")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}

	super := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	migratedCount, err := p.Repo.SetDatabaseEncryptionMode(super, req.Enabled)
	if err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}

	p.Audit.Record("", claims.Username, r.RemoteAddr, "system.db_encryption_toggled", "system", "postgres_encryption", map[string]any{
		"enabled":          req.Enabled,
		"migrated_secrets": migratedCount,
	})
	p.Repo.SyncAudit()

	writeJSON(w, http.StatusOK, map[string]any{
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"migrated_secrets":      migratedCount,
	})
}
