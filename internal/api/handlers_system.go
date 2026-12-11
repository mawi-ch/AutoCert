package api

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/applog"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

func (p *Platform) handleSystemInfo(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	stored := p.Repo.GetSystemSettings(p.defaultSystemSettings())
	p.cfgMu.RLock()
	baseDomain := p.Cfg.BaseDomain
	adminAddr, enrollAddr, crlAddr, winCAAddr, agentAddr := p.Cfg.AdminListenAddr, p.Cfg.EnrollListenAddr, p.Cfg.CRLListenAddr, p.Cfg.WinCAListenAddr, p.Cfg.AgentListenAddr
	p.cfgMu.RUnlock()
	// Saved listener ports are only bound at the next start.
	restartRequired := stored.AdminListenAddr != adminAddr ||
		stored.EnrollListenAddr != enrollAddr ||
		stored.CRLListenAddr != crlAddr ||
		stored.WinCAListenAddr != winCAAddr ||
		stored.AgentListenAddr != p.defaultSystemSettings().AgentListenAddr ||
		stored.BaseDomain != baseDomain // ACME URLs and the TLS certificate are built at startup
	writeJSON(w, http.StatusOK, map[string]any{
		"restart_required":      restartRequired,
		"base_domain":           baseDomain,
		"version":               version.Version,
		"stage":                 version.Stage,
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"storage_backend":       p.Repo.StorageBackend(),
		"is_superadmin":         claims.GlobalRole == "GlobalSuperAdmin",
		"modules": map[string]bool{
			"public_acme_enabled":  p.Repo.IsPublicACMEEnabled(),
			"internal_pki_enabled": p.Repo.IsInternalPKIEnabled(),
			"win_ca_enabled":       p.Repo.IsWinCAEnabled(),
		},
		"listeners": map[string]string{
			"admin_https":   adminAddr,
			"enroll_acme":   enrollAddr,
			"crl_ocsp_http": crlAddr,
			"win_ca_https":  winCAAddr,
			"agent_mtls":    agentAddr,
		},
	})
}

func (p *Platform) defaultSystemSettings() store.SystemRuntimeSettings {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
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
	// Global network/security settings (listeners, IP ACLs, limits) are not for tenant roles.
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
	req.BaseDomain = strings.ToLower(strings.TrimSpace(req.BaseDomain))
	if req.BaseDomain != "localhost" && !validHostname(req.BaseDomain, false) && net.ParseIP(req.BaseDomain) == nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.san_invalid", req.BaseDomain)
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
		p.cfgMu.Lock()
		p.Cfg.AdminIPAllowlist = adminNets
		p.cfgMu.Unlock()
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
	req.RevokeReplacedAfterDays = min(max(req.RevokeReplacedAfterDays, 0), 365)
	if bad := validateDNSZoneServers(req.ACMEDNSResolver, req.DNSZoneServers); bad != "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.dns_zone_server_invalid", bad)
		return
	}

	prev := p.Repo.GetSystemSettings(p.defaultSystemSettings())
	// A module can only be switched off as long as it has not issued valid certificates (otherwise renewal and revocation would be missing).
	for _, m := range []struct {
		off    bool
		key    string
		source func(string) bool
	}{
		{prev.InternalPKIEnabled && !req.InternalPKIEnabled, "msg.api.module_in_use_pki", func(s string) bool { return s == "internal_ca" || s == "ad_autoenroll" }},
		{prev.PublicACMEEnabled && !req.PublicACMEEnabled, "msg.api.module_in_use_acme", func(s string) bool { return s == "public_acme" }},
	} {
		if !m.off {
			continue
		}
		if n := p.validCertCount(m.source); n > 0 {
			p.fail(w, r, http.StatusConflict, m.key, n)
			return
		}
	}
	restartRequired := prev.AdminListenAddr != req.AdminListenAddr ||
		prev.EnrollListenAddr != req.EnrollListenAddr ||
		prev.CRLListenAddr != req.CRLListenAddr ||
		prev.WinCAListenAddr != req.WinCAListenAddr ||
		prev.AgentListenAddr != req.AgentListenAddr ||
		prev.BaseDomain != req.BaseDomain

	super := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	if err := p.Repo.UpdateSystemSettings(super, req); err != nil {
		p.failErr(w, r, http.StatusInternalServerError, err)
		return
	}
	p.cfgMu.Lock()
	p.Cfg.WinCAEnabled = req.WinCAEnabled
	p.Cfg.PublicCRLBaseURL = strings.TrimSpace(req.PublicCRLBaseURL)
	crlBaseURL := p.Cfg.PublicCRLBaseURL
	p.Cfg.RateLimitRPS = req.RateLimitRPS
	p.Cfg.BruteforceMaxAttempts = req.BruteforceMaxAttempts
	p.Cfg.BruteforceLockoutMinutes = req.BruteforceLockoutMinutes
	p.Cfg.BackupScheduleHours = req.BackupScheduleHours
	p.Cfg.BackupRetentionDays = req.BackupRetentionDays
	p.cfgMu.Unlock()
	if p.PKI != nil {
		p.PKI.SetPublicCRLBaseURL(crlBaseURL)
	}
	// Rate limit and brute-force protection apply immediately (not only after a restart).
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

// validCertCount counts non-revoked, non-expired certificates of the matching sources across all tenants.
func (p *Platform) validCertCount(source func(string) bool) int {
	now, n := time.Now(), 0
	for _, c := range p.Repo.ListCertificates(store.AccessScope{IsSuperAdmin: true}) {
		if source(c.SourceType) && c.RevokedAt == nil && c.Status != "revoked" && c.NotAfter.After(now) {
			n++
		}
	}
	return n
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

	p.Audit.Record("", claims.Username, r.RemoteAddr, "system.db_encryption_toggled", "system", "db_encryption", map[string]any{
		"enabled":          req.Enabled,
		"migrated_secrets": migratedCount,
	})
	p.Repo.SyncAudit()

	writeJSON(w, http.StatusOK, map[string]any{
		"db_encryption_enabled": p.Vault.IsEncryptionEnabled(),
		"migrated_secrets":      migratedCount,
	})
}

func (p *Platform) handleGetSystemLogs(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if !claims.IsGlobal() {
		p.fail(w, r, http.StatusForbidden, "msg.api.settings_global_only")
		return
	}
	if p.AppLog == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"entries":    []applog.Entry{},
			"components": []string{},
			"total":      0,
		})
		return
	}
	q := r.URL.Query()
	limit := applog.ParseLimit(q.Get("limit"), 200, 2000)
	entries, components, total := p.AppLog.List(q.Get("level"), q.Get("component"), q.Get("q"), limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"entries":    entries,
		"components": components,
		"total":      total,
	})
}

func (p *Platform) handleClearSystemLogs(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		p.fail(w, r, http.StatusForbidden, "msg.api.superadmin_only")
		return
	}
	if p.AppLog != nil {
		p.AppLog.Clear()
	}
	p.Audit.Record("", claims.Username, auth.ExtractRemoteIP(r).String(), "system.logs_cleared", "system", "app_log", nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleared"})
}
