package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// --- Dauerhafte Live-TLS-Endpunkt-Überwachung & Incidents ---

func (p *Platform) handleListEndpoints(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, p.Repo.ListEndpoints(scope))
}

func (p *Platform) handleCreateEndpoint(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		Name           string `json:"name"`
		Host           string `json:"host"`
		Port           int    `json:"port"`
		Protocol       string `json:"protocol"`
		SNI            string `json:"sni"`
		ExpectedCertID string `json:"expected_cert_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	if strings.TrimSpace(req.Host) == "" {
		writeError(w, http.StatusBadRequest, "Bitte Hostname oder IP-Adresse angeben")
		return
	}
	if req.Port <= 0 {
		req.Port = 443
	}
	if req.Protocol == "" {
		req.Protocol = "https"
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = fmt.Sprintf("%s:%d", req.Host, req.Port)
	}

	ep := &store.MonitoredEndpoint{
		TenantID:       scope.TenantID,
		ExpectedCertID: strings.TrimSpace(req.ExpectedCertID),
		Name:           strings.TrimSpace(req.Name),
		Host:           strings.TrimSpace(req.Host),
		Port:           req.Port,
		Protocol:       req.Protocol,
		SNI:            strings.TrimSpace(req.SNI),
		HealthState:    "unknown",
	}
	if err := p.Repo.SaveEndpoint(scope, ep); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ep = p.runEndpointCheck(r.Context(), scope, ep)

	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "monitor.endpoint_created", "endpoint", ep.ID, map[string]any{
		"host":   ep.Host,
		"port":   ep.Port,
		"health": ep.HealthState,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusCreated, ep)
}

func (p *Platform) handleCheckEndpoint(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	ep, err := p.Repo.GetEndpoint(scope, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	ep = p.runEndpointCheck(r.Context(), scope, ep)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, ep)
}

func (p *Platform) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteEndpoint(scope, id); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "monitor.endpoint_deleted", "endpoint", id, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (p *Platform) runEndpointCheck(ctx context.Context, scope store.AccessScope, ep *store.MonitoredEndpoint) *store.MonitoredEndpoint {
	expectedThumb := ""
	if ep.ExpectedCertID != "" {
		if c, err := p.Repo.GetCertificate(scope, ep.ExpectedCertID); err == nil {
			expectedThumb = c.ThumbprintSHA256
		}
	}
	res, err := monitor.ProbeEndpoint(ctx, ep.Host, ep.Port, ep.Protocol, ep.SNI, expectedThumb)
	now := time.Now().UTC()
	ep.LastCheckedAt = &now
	dedupKey := fmt.Sprintf("endpoint:%s", ep.ID)

	if err != nil {
		ep.HealthState = "unreachable"
		ep.LastError = err.Error()
		ep.ChainValid = false
		_, _ = p.Alerts.ReportProblem(ctx, scope, ep.TenantID, dedupKey, "critical", "TLS-Endpunkt nicht erreichbar: "+ep.Name, err.Error())
	} else {
		ep.ObservedThumbprint = res.ObservedThumbprint
		ep.ObservedNotAfter = &res.NotAfter
		ep.DaysRemaining = res.DaysRemaining
		ep.ThumbprintMatches = res.ThumbprintMatches
		ep.ChainValid = res.ChainLength > 0
		ep.HealthState = res.HealthState
		ep.LastError = ""
		if res.HealthState == "critical" {
			_, _ = p.Alerts.ReportProblem(ctx, scope, ep.TenantID, dedupKey, "critical", "Kritischer Zertifikatsstatus auf "+ep.Name,
				fmt.Sprintf("Restlaufzeit=%d Tage, ThumbprintMatch=%v", res.DaysRemaining, res.ThumbprintMatches))
		} else {
			p.Alerts.ReportRecovery(ctx, scope, ep.TenantID, dedupKey)
		}
	}
	_ = p.Repo.SaveEndpoint(scope, ep)
	return ep
}

func (p *Platform) handleListIncidents(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	writeJSON(w, http.StatusOK, p.Repo.ListIncidents(scope))
}

func (p *Platform) handleResolveIncident(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	inc, err := p.Repo.ResolveIncidentByID(scope, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "monitor.incident_resolved", "incident", inc.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, inc)
}

// --- Alarmkanäle (Microsoft Teams, PSA-Webhook, SMTP / M365) ---

func (p *Platform) handleGetAlertConfig(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	cfg := p.Repo.GetAlertConfig(scope, scope.TenantID)
	if cfg == nil {
		cfg = &store.AlertChannelConfig{TenantID: scope.TenantID, SMTPTo: []string{}}
	}
	// Secrets aus Sicherheitsgründen maskieren
	masked := *cfg
	if masked.TicketHMACKey != "" {
		masked.TicketHMACKey = "••••••••"
	}
	if masked.M365ClientSecret != "" {
		masked.M365ClientSecret = "••••••••"
	}
	writeJSON(w, http.StatusOK, masked)
}

func (p *Platform) handleSaveAlertConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	var req struct {
		TeamsWebhookURL  string   `json:"teams_webhook_url"`
		TicketHookURL    string   `json:"ticket_hook_url"`
		TicketHMACKey    string   `json:"ticket_hmac_key"`
		SMTPHostPort     string   `json:"smtp_host_port"`
		SMTPFrom         string   `json:"smtp_from"`
		SMTPTo           []string `json:"smtp_to"`
		M365Enabled      bool     `json:"m365_enabled"`
		M365TenantID     string   `json:"m365_tenant_id"`
		M365ClientID     string   `json:"m365_client_id"`
		M365ClientSecret string   `json:"m365_client_secret"`
		M365SenderUPN    string   `json:"m365_sender_upn"`
		M365Recipients   []string `json:"m365_recipients"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	existing := p.Repo.GetAlertConfig(scope, scope.TenantID)
	hmacKey := strings.TrimSpace(req.TicketHMACKey)
	if hmacKey == "••••••••" && existing != nil {
		hmacKey = existing.TicketHMACKey
	}
	m365Secret := strings.TrimSpace(req.M365ClientSecret)
	if m365Secret == "••••••••" && existing != nil {
		m365Secret = existing.M365ClientSecret
	}

	cfg := &store.AlertChannelConfig{
		TenantID:         scope.TenantID,
		TeamsWebhookURL:  strings.TrimSpace(req.TeamsWebhookURL),
		TicketHookURL:    strings.TrimSpace(req.TicketHookURL),
		TicketHMACKey:    hmacKey,
		SMTPHostPort:     strings.TrimSpace(req.SMTPHostPort),
		SMTPFrom:         strings.TrimSpace(req.SMTPFrom),
		SMTPTo:           req.SMTPTo,
		M365Enabled:      req.M365Enabled,
		M365TenantID:     strings.TrimSpace(req.M365TenantID),
		M365ClientID:     strings.TrimSpace(req.M365ClientID),
		M365ClientSecret: m365Secret,
		M365SenderUPN:    strings.TrimSpace(req.M365SenderUPN),
		M365Recipients:   req.M365Recipients,
	}
	if err := p.Repo.SaveAlertConfig(scope, cfg); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "monitor.alerts_configured", "alert_config", scope.TenantID, map[string]bool{
		"teams":      cfg.TeamsWebhookURL != "",
		"ticket":     cfg.TicketHookURL != "",
		"smtp":       cfg.SMTPHostPort != "",
		"m365_graph": cfg.M365Enabled,
	})
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (p *Platform) handleSendTestAlert(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	dedup := fmt.Sprintf("test-alert-%d", time.Now().UnixNano())
	inc, err := p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, dedup, "info", "AutoCert Test-Alarm",
		fmt.Sprintf("Ausgelöst durch %s über die WebGUI (Teams / PSA-Webhook / SMTP).", claims.Username))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	p.Alerts.ReportRecovery(r.Context(), scope, scope.TenantID, dedup)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent", "incident_id": inc.ID})
}

// --- Active Directory (LDAPS) & Microsoft Entra ID (OIDC/PKCE) ---

func (p *Platform) handlePublicSSOProviders(w http.ResponseWriter, _ *http.Request) {
	cfg := p.Repo.GetSSOConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"ad_enabled":       cfg.ADEnabled,
		"ad_domain_suffix": cfg.ADDomainSuffix,
		"entra_enabled":    cfg.EntraEnabled,
	})
}

func (p *Platform) handleEntraLoginURL(w http.ResponseWriter, _ *http.Request) {
	cfg := p.Repo.GetSSOConfig()
	if !cfg.EntraEnabled || cfg.EntraTenantID == "" || cfg.EntraClientID == "" {
		writeError(w, http.StatusBadRequest, "Microsoft Entra ID OIDC ist noch nicht konfiguriert")
		return
	}
	url, state, _, err := auth.BuildEntraAuthURL(auth.EntraOIDCConfig{
		EntraTenantID: cfg.EntraTenantID,
		ClientID:      cfg.EntraClientID,
		RedirectURL:   cfg.EntraRedirectURL,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"auth_url": url, "state": state})
}

func (p *Platform) handleGetSSOConfig(w http.ResponseWriter, _ *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin darf globale Identity-Provider einsehen")
		return
	}
	cfg := p.Repo.GetSSOConfig()
	masked := *cfg
	if masked.EntraClientSecret != "" {
		masked.EntraClientSecret = "••••••••"
	}
	writeJSON(w, http.StatusOK, masked)
}

func (p *Platform) handleSaveSSOConfig(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims) {
	if claims.GlobalRole != "GlobalSuperAdmin" {
		writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin darf Identity-Provider konfigurieren")
		return
	}
	var req store.SSOProviderConfig
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	existing := p.Repo.GetSSOConfig()
	if req.EntraClientSecret == "••••••••" && existing != nil {
		req.EntraClientSecret = existing.EntraClientSecret
	}
	scope := store.AccessScope{IsSuperAdmin: true, Actor: claims.Username}
	if err := p.Repo.SaveSSOConfig(scope, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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
		writeError(w, http.StatusForbidden, "Nur GlobalSuperAdmin")
		return
	}
	var req struct {
		LDAPSHostPort   string `json:"ldaps_host_port"`
		Username        string `json:"username"`
		Password        string `json:"password"`
		InsecureSkipTLS bool   `json:"insecure_skip_tls"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON-Format")
		return
	}
	host, _, _ := net.SplitHostPort(req.LDAPSHostPort)
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: req.InsecureSkipTLS,
	}
	if err := p.Auth.AuthenticateADLDAPS(r.Context(), req.LDAPSHostPort, req.Username, req.Password, tlsCfg); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "message": "Active Directory LDAPS Bind erfolgreich!"})
}
