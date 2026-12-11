package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/monitor"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// --- Continuous live TLS endpoint monitoring & incidents ---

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
		RelayAgentID   string `json:"relay_agent_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 32*1024)).Decode(&req); err != nil {
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	if strings.TrimSpace(req.Host) == "" {
		p.fail(w, r, http.StatusBadRequest, "msg.api.host_required")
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
	if certID := strings.TrimSpace(req.ExpectedCertID); certID != "" {
		if _, err := p.Repo.GetCertificate(scope, certID); err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
	}

	if relayID := strings.TrimSpace(req.RelayAgentID); relayID != "" {
		ag, err := p.Repo.GetAgent(scope, relayID)
		if err != nil {
			p.failErr(w, r, http.StatusBadRequest, err)
			return
		}
		if !ag.IsSiteRelay {
			p.fail(w, r, http.StatusBadRequest, "msg.api.crl_relay_requires_site_relay")
			return
		}
	}

	ep := &store.MonitoredEndpoint{
		TenantID:       scope.TenantID,
		ExpectedCertID: strings.TrimSpace(req.ExpectedCertID),
		RelayAgentID:   strings.TrimSpace(req.RelayAgentID),
		Name:           strings.TrimSpace(req.Name),
		Host:           strings.TrimSpace(req.Host),
		Port:           req.Port,
		Protocol:       req.Protocol,
		SNI:            strings.TrimSpace(req.SNI),
		HealthState:    "unknown",
	}
	if err := p.Repo.SaveEndpoint(scope, ep); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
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
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	ep = p.runEndpointCheck(r.Context(), scope, ep)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, ep)
}

func (p *Platform) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	id := r.PathValue("id")
	if err := p.Repo.DeleteEndpoint(scope, id); err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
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
	if ep.RelayAgentID != "" {
		payload, _ := json.Marshal(map[string]any{
			"endpoint_id":         ep.ID,
			"host":                ep.Host,
			"port":                ep.Port,
			"protocol":            ep.Protocol,
			"sni":                 ep.SNI,
			"expected_thumbprint": expectedThumb,
		})
		_ = p.Repo.EnqueueAgentJob(scope, &store.AgentJob{
			TenantID:    ep.TenantID,
			AgentID:     ep.RelayAgentID,
			TargetID:    ep.ID,
			JobType:     "tls_probe",
			PayloadJSON: payload,
		})
		return ep
	}
	roots := monitor.TenantRootPool(p.Repo.ListCAs(store.AccessScope{TenantID: ep.TenantID}))
	res, err := monitor.ProbeEndpointWithRoots(ctx, ep.Host, ep.Port, ep.Protocol, ep.SNI, expectedThumb, roots)
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	return p.applyEndpointProbeResult(ctx, scope, ep, res, errStr)
}

func (p *Platform) applyEndpointProbeResult(ctx context.Context, scope store.AccessScope, ep *store.MonitoredEndpoint, res *monitor.ProbeResult, probeErr string) *store.MonitoredEndpoint {
	now := time.Now().UTC()
	ep.LastCheckedAt = &now
	dedupKey := fmt.Sprintf("endpoint:%s", ep.ID)

	if probeErr != "" || res == nil {
		ep.HealthState = "unreachable"
		ep.LastError = probeErr
		ep.ChainValid = false
		if p.Alerts != nil {
			_, _ = p.Alerts.ReportProblem(ctx, scope, ep.TenantID, dedupKey, "critical", store.Text("msg.alert.endpoint_unreachable", ep.Name), store.Text("msg.alert.error", probeErr))
		}
	} else {
		ep.ObservedThumbprint = res.ObservedThumbprint
		ep.ObservedNotAfter = &res.NotAfter
		ep.DaysRemaining = res.DaysRemaining
		ep.ThumbprintMatches = res.ThumbprintMatches
		ep.ChainValid = res.ChainValid && res.HostnameValid
		ep.HostnameValid = res.HostnameValid
		ep.TLSVersion = res.TLSVersion
		ep.CipherSuite = res.CipherSuite
		ep.KeyExchange = res.KeyExchange
		ep.HealthState = res.HealthState
		ep.LastError = res.VerifyError
		if p.Alerts != nil {
			if res.HealthState == "critical" {
				_, _ = p.Alerts.ReportProblem(ctx, scope, ep.TenantID, dedupKey, "critical", store.Text("msg.alert.endpoint_critical", ep.Name),
					store.Text("msg.alert.endpoint_critical_details", strconv.Itoa(res.DaysRemaining), strconv.FormatBool(res.ThumbprintMatches)))
			} else {
				p.Alerts.ReportRecovery(ctx, scope, ep.TenantID, dedupKey)
			}
		}
	}
	_ = p.Repo.SaveEndpoint(scope, ep)
	return ep
}

func (p *Platform) handleListIncidents(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	lang := i18n.FromRequest(r)
	list := p.Repo.ListIncidents(scope)
	for i, inc := range list {
		list[i] = inc.Localized(lang)
	}
	writeJSON(w, http.StatusOK, list)
}

func (p *Platform) handleResolveIncident(w http.ResponseWriter, r *http.Request, claims *auth.SessionClaims, scope store.AccessScope) {
	inc, err := p.Repo.ResolveIncidentByID(scope, r.PathValue("id"))
	if err != nil {
		p.failErr(w, r, http.StatusNotFound, err)
		return
	}
	p.Audit.Record(scope.TenantID, claims.Username, r.RemoteAddr, "monitor.incident_resolved", "incident", inc.ID, nil)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, inc.Localized(i18n.FromRequest(r)))
}

// --- Alert channels (Microsoft Teams, PSA webhook, SMTP / M365) ---

func (p *Platform) handleGetAlertConfig(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	cfg := p.Repo.GetAlertConfig(scope, scope.TenantID)
	if cfg == nil {
		cfg = &store.AlertChannelConfig{TenantID: scope.TenantID, SMTPTo: []string{}}
	}
	// Mask secrets for security reasons
	masked := *cfg
	masked.TeamsWebhookURL = maskWebhookURL(masked.TeamsWebhookURL)
	masked.TicketHookURL = maskWebhookURL(masked.TicketHookURL)
	if masked.TicketHMACKey != "" {
		masked.TicketHMACKey = secretMask
	}
	if masked.M365ClientSecret != "" {
		masked.M365ClientSecret = secretMask
	}
	masked.TicketHMACKeySealed = nil
	masked.M365ClientSecretSealed = nil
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
		p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_json")
		return
	}
	existing := p.Repo.GetAlertConfig(scope, scope.TenantID)
	hmacKey := strings.TrimSpace(req.TicketHMACKey)
	if hmacKey == secretMask && existing != nil {
		hmacKey = existing.TicketHMACKey
	}
	m365Secret := strings.TrimSpace(req.M365ClientSecret)
	if m365Secret == secretMask && existing != nil {
		m365Secret = existing.M365ClientSecret
	}

	cfg := &store.AlertChannelConfig{
		TenantID:         scope.TenantID,
		TeamsWebhookURL:  keepIfMasked(strings.TrimSpace(req.TeamsWebhookURL), existingField(existing, true)),
		TicketHookURL:    keepIfMasked(strings.TrimSpace(req.TicketHookURL), existingField(existing, false)),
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
		p.failErr(w, r, http.StatusBadRequest, err)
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
	var req struct {
		Channel string `json:"channel"` // empty = all channels via a test incident
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&req)
	if req.Channel != "" {
		if !slices.Contains(monitor.AlertChannels, req.Channel) {
			p.fail(w, r, http.StatusBadRequest, "msg.api.invalid_request")
			return
		}
		inc := &store.Incident{ID: "test", TenantID: scope.TenantID, DedupKey: "test", Severity: "info", State: "open", Title: msg(r, "msg.alert.test_title"),
			Details: msg(r, "msg.alert.test_details_channel", claims.Username, req.Channel)}
		err := p.Alerts.SendTest(r.Context(), req.Channel, inc)
		if errors.Is(err, monitor.ErrChannelNotConfigured) {
			p.fail(w, r, http.StatusBadRequest, "msg.api.alert_channel_not_configured")
			return
		}
		if err != nil {
			p.fail(w, r, http.StatusBadGateway, "msg.api.alert_test_failed", err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
		return
	}
	dedup := fmt.Sprintf("test-alert-%d", time.Now().UnixNano())
	inc, err := p.Alerts.ReportProblem(r.Context(), scope, scope.TenantID, dedup, "info", store.Text("msg.alert.test_title"),
		store.Text("msg.alert.test_details", claims.Username))
	if err != nil {
		p.failErr(w, r, http.StatusBadRequest, err)
		return
	}
	p.Alerts.ReportRecovery(r.Context(), scope, scope.TenantID, dedup)
	p.Repo.SyncAudit()
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent", "incident_id": inc.ID})
}

// --- Active Directory (LDAPS) & Microsoft Entra ID (OIDC/PKCE) ---

const secretMask = "••••••••"

// maskWebhookURL hides path and query of a webhook URL (they usually contain the access token); only scheme and host remain visible.
func maskWebhookURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return secretMask
	}
	return u.Scheme + "://" + u.Host + "/" + secretMask
}

// keepIfMasked returns the stored value when the client sends back the masked representation unchanged.
func keepIfMasked(submitted, stored string) string {
	if stored != "" && submitted == maskWebhookURL(stored) {
		return stored
	}
	return submitted
}

func existingField(cfg *store.AlertChannelConfig, teams bool) string {
	if cfg == nil {
		return ""
	}
	if teams {
		return cfg.TeamsWebhookURL
	}
	return cfg.TicketHookURL
}
