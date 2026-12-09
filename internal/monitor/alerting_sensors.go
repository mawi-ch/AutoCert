package monitor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/store"
)

// AlertDispatcher verwaltet zustandsbasierte Incidents (Deduplizierung, Auto-Create & Auto-Resolve)
// für PSA-/Ticketsysteme, Microsoft Teams Adaptive Cards und SMTP-E-Mail-Alarme.
type AlertDispatcher struct {
	repo            *store.Repository
	TeamsWebhookURL string
	TicketHookURL   string
	TicketHMACKey   string
	SMTPHostPort    string
	SMTPFrom        string
	SMTPTo          []string
}

func NewAlertDispatcher(repo *store.Repository) *AlertDispatcher {
	return &AlertDispatcher{repo: repo}
}

// ReportProblem öffnet oder aktualisiert einen deduplizierten Incident und löst nur beim Erstauftreten
// ein neues Ticket / einen Push-Alarm aus (verhindert Ticket-Stürme!).
// Titel und Details sind übersetzbar; Kanäle (Teams, PSA, E-Mail) erhalten die Standardsprache,
// die Oberfläche übersetzt beim Abruf.
func (a *AlertDispatcher) ReportProblem(ctx context.Context, scope store.AccessScope, tenantID, dedupKey, severity string, title, details store.I18nText) (*store.Incident, error) {
	inc, created, err := a.repo.UpsertIncident(scope, &store.Incident{
		TenantID:    tenantID,
		DedupKey:    dedupKey,
		Severity:    severity,
		Title:       title.String(i18n.Default),
		Details:     details.String(i18n.Default),
		TitleText:   &title,
		DetailsText: &details,
	})
	if err != nil {
		return nil, err
	}
	if created {
		a.dispatchEvent(ctx, "incident.created", inc)
	}
	return inc, nil
}

// ReportRecovery schliesst einen offenen Incident automatisch bei Selbstheilung (z. B. erfolgreicher Re-Deploy)
// und sendet ein incident.resolved Event an das angebundene PSA-/Ticketsystem.
func (a *AlertDispatcher) ReportRecovery(ctx context.Context, scope store.AccessScope, tenantID, dedupKey string) {
	inc, resolved, err := a.repo.ResolveIncidentByDedupKey(scope, tenantID, dedupKey)
	if err == nil && resolved && inc != nil {
		a.dispatchEvent(ctx, "incident.resolved", inc)
	}
}

// AlertChannels sind die Alarmkanäle in fester Reihenfolge.
var AlertChannels = []string{"ticket", "teams", "smtp", "m365"}

// ErrChannelNotConfigured: der Kanal ist für den Mandanten nicht eingerichtet.
var ErrChannelNotConfigured = errors.New("Alarmkanal nicht eingerichtet")

// channelConfig vereint globale Vorgaben und die Mandanten-Konfiguration (Mandant gewinnt pro Feld).
func (a *AlertDispatcher) channelConfig(tenantID string) store.AlertChannelConfig {
	c := store.AlertChannelConfig{TeamsWebhookURL: a.TeamsWebhookURL, TicketHookURL: a.TicketHookURL, TicketHMACKey: a.TicketHMACKey,
		SMTPHostPort: a.SMTPHostPort, SMTPFrom: a.SMTPFrom, SMTPTo: a.SMTPTo}
	if a.repo == nil || tenantID == "" {
		return c
	}
	cfg := a.repo.GetAlertConfig(store.AccessScope{IsSuperAdmin: true}, tenantID)
	if cfg == nil {
		return c
	}
	pick := func(dst *string, v string) {
		if v != "" {
			*dst = v
		}
	}
	pick(&c.TeamsWebhookURL, cfg.TeamsWebhookURL)
	pick(&c.TicketHookURL, cfg.TicketHookURL)
	pick(&c.TicketHMACKey, cfg.TicketHMACKey)
	pick(&c.SMTPHostPort, cfg.SMTPHostPort)
	pick(&c.SMTPFrom, cfg.SMTPFrom)
	if len(cfg.SMTPTo) > 0 {
		c.SMTPTo = cfg.SMTPTo
	}
	c.M365Enabled, c.M365TenantID, c.M365ClientID, c.M365ClientSecret, c.M365SenderUPN, c.M365Recipients =
		cfg.M365Enabled, cfg.M365TenantID, cfg.M365ClientID, cfg.M365ClientSecret, cfg.M365SenderUPN, cfg.M365Recipients
	return c
}

func (a *AlertDispatcher) dispatchEvent(ctx context.Context, eventType string, inc *store.Incident) {
	c := a.channelConfig(inc.TenantID)
	for _, ch := range AlertChannels {
		_ = sendChannel(ctx, c, ch, eventType, inc) // Alarmierung ist best effort; Fehler zeigt der Kanal-Test
	}
}

// SendTest schickt einen Test-Alarm nur über einen Kanal und meldet dessen Fehler.
func (a *AlertDispatcher) SendTest(ctx context.Context, channel string, inc *store.Incident) error {
	return sendChannel(ctx, a.channelConfig(inc.TenantID), channel, "incident.test", inc)
}

func postJSON(ctx context.Context, target string, body []byte, hdr map[string]string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

func sendChannel(ctx context.Context, c store.AlertChannelConfig, channel, eventType string, inc *store.Incident) error {
	switch channel {
	case "ticket": // PSA / Ticketsystem Webhook (mit Korrelations-ID & HMAC-SHA256 Signatur)
		if c.TicketHookURL == "" {
			return ErrChannelNotConfigured
		}
		payload, _ := json.Marshal(map[string]any{
			"event":          eventType,
			"correlation_id": inc.ID,
			"dedup_key":      inc.DedupKey,
			"tenant_id":      inc.TenantID,
			"severity":       inc.Severity,
			"title":          inc.Title,
			"details":        inc.Details,
			"state":          inc.State,
			"timestamp":      time.Now().UTC(),
		})
		hdr := map[string]string{}
		if c.TicketHMACKey != "" {
			mac := hmac.New(sha256.New, []byte(c.TicketHMACKey))
			mac.Write(payload)
			hdr["X-AutoCert-Signature"] = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return postJSON(ctx, c.TicketHookURL, payload, hdr)
	case "teams": // Microsoft Teams Workflow / Adaptive Card Webhook
		if c.TeamsWebhookURL == "" {
			return ErrChannelNotConfigured
		}
		card, _ := json.Marshal(map[string]any{
			"type": "message",
			"attachments": []map[string]any{
				{
					"contentType": "application/vnd.microsoft.card.adaptive",
					"content": map[string]any{
						"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
						"type":    "AdaptiveCard",
						"version": "1.4",
						"body": []map[string]any{
							{"type": "TextBlock", "size": "Large", "weight": "Bolder", "text": fmt.Sprintf("[AutoCert %s] %s", strings.ToUpper(inc.Severity), inc.Title)},
							{"type": "TextBlock", "wrap": true, "text": inc.Details},
							{"type": "FactSet", "facts": []map[string]string{
								{"title": "Event", "value": eventType},
								{"title": "Tenant", "value": inc.TenantID},
								{"title": "Status", "value": inc.State},
							}},
						},
					},
				},
			},
		})
		return postJSON(ctx, c.TeamsWebhookURL, card, nil)
	case "smtp": // Klassischer SMTP-Alarm
		if c.SMTPHostPort == "" || len(c.SMTPTo) == 0 {
			return ErrChannelNotConfigured
		}
		msg := fmt.Sprintf("Subject: [AutoCert %s] %s (%s)\r\n\r\n%s\r\n", strings.ToUpper(inc.Severity), inc.Title, eventType, inc.Details)
		return smtp.SendMail(c.SMTPHostPort, nil, c.SMTPFrom, c.SMTPTo, []byte(msg))
	case "m365": // Microsoft 365 Graph API OAuth2 Mail.Send (ohne Basic-Auth SMTP)
		if !c.M365Enabled || c.M365TenantID == "" || c.M365ClientID == "" || c.M365ClientSecret == "" || c.M365SenderUPN == "" || len(c.M365Recipients) == 0 {
			return ErrChannelNotConfigured
		}
		subj := fmt.Sprintf("[AutoCert %s] %s (%s)", strings.ToUpper(inc.Severity), inc.Title, eventType)
		return sendM365GraphMail(ctx, c.M365TenantID, c.M365ClientID, c.M365ClientSecret, c.M365SenderUPN, c.M365Recipients, subj, inc.Details)
	}
	return ErrChannelNotConfigured
}

func sendM365GraphMail(ctx context.Context, tenantID, clientID, clientSecret, senderUPN string, recipients []string, subject, body string) error {
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", "https://graph.microsoft.com/.default")
	form.Set("grant_type", "client_credentials")

	tokenURL := fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(tenantID))
	tReq, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	tReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{Timeout: 12 * time.Second}
	tResp, err := client.Do(tReq)
	if err != nil {
		return err
	}
	defer tResp.Body.Close()
	if tResp.StatusCode < 200 || tResp.StatusCode >= 300 {
		return fmt.Errorf("entra token HTTP %d", tResp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(tResp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return fmt.Errorf("ungültiges OAuth2 Access-Token")
	}

	toList := make([]map[string]any, 0, len(recipients))
	for _, r := range recipients {
		r = strings.TrimSpace(r)
		if r != "" {
			toList = append(toList, map[string]any{"emailAddress": map[string]string{"address": r}})
		}
	}
	if len(toList) == 0 {
		return nil
	}
	mailPayload, _ := json.Marshal(map[string]any{
		"message": map[string]any{
			"subject":      subject,
			"body":         map[string]string{"contentType": "Text", "content": body},
			"toRecipients": toList,
		},
		"saveToSentItems": false,
	})
	sendURL := fmt.Sprintf("https://graph.microsoft.com/v1.0/users/%s/sendMail", url.PathEscape(senderUPN))
	mReq, err := http.NewRequestWithContext(ctx, http.MethodPost, sendURL, bytes.NewReader(mailPayload))
	if err != nil {
		return err
	}
	mReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	mReq.Header.Set("Content-Type", "application/json")
	mResp, err := client.Do(mReq)
	if err != nil {
		return err
	}
	defer mResp.Body.Close()
	if mResp.StatusCode < 200 || mResp.StatusCode >= 300 {
		return fmt.Errorf("graph sendMail HTTP %d", mResp.StatusCode)
	}
	return nil
}

// MonitoringSummary liefert strukturierte Kennzahlen für PRTG (REST Custom v2), Checkmk, Zabbix & Prometheus.
type MonitoringSummary struct {
	TotalCertificates int `json:"total_certificates"`
	ValidCertificates int `json:"valid_certificates"`
	ExpiringWarning   int `json:"expiring_warning"`
	ExpiringCritical  int `json:"expiring_critical"`
	RevokedCount      int `json:"revoked_count"`
	MinDaysRemaining  int `json:"min_days_remaining"`
	OpenIncidents     int `json:"open_incidents"`
	UnhealthyTargets  int `json:"unhealthy_targets"`
	PRTG              any `json:"prtg"`
}

func BuildMonitoringSummary(repo *store.Repository, scope store.AccessScope) MonitoringSummary {
	certs := repo.ListCertificates(scope)
	endpoints := repo.ListEndpoints(scope)
	incidents := repo.ListIncidents(scope)

	sum := MonitoringSummary{
		TotalCertificates: len(certs),
		MinDaysRemaining:  9999,
	}
	for _, c := range certs {
		if c.Status == "revoked" {
			sum.RevokedCount++
			continue
		}
		days := int(time.Until(c.NotAfter).Hours() / 24)
		if days < sum.MinDaysRemaining {
			sum.MinDaysRemaining = days
		}
		if days <= 7 {
			sum.ExpiringCritical++
		} else if days <= 21 {
			sum.ExpiringWarning++
		} else {
			sum.ValidCertificates++
		}
	}
	if sum.MinDaysRemaining == 9999 {
		sum.MinDaysRemaining = 0
	}
	for _, ep := range endpoints {
		if ep.HealthState == "critical" || ep.HealthState == "unreachable" {
			sum.UnhealthyTargets++
		}
	}
	for _, inc := range incidents {
		if inc.State != "resolved" {
			sum.OpenIncidents++
		}
	}

	// Direkt kompatibles Paessler PRTG Custom REST Sensor Format
	sum.PRTG = map[string]any{
		"result": []map[string]any{
			{"channel": "Gueltige Zertifikate", "value": sum.ValidCertificates},
			{"channel": "Warnung Ablauf (<=21d)", "value": sum.ExpiringWarning, "limitmaxwarning": 0, "limitmode": 1},
			{"channel": "Kritisch Ablauf (<=7d)", "value": sum.ExpiringCritical, "limitmaxerror": 0, "limitmode": 1},
			{"channel": "Kuerzeste Restlaufzeit (Tage)", "value": sum.MinDaysRemaining, "limitminwarning": 14, "limitminerror": 7, "limitmode": 1},
			{"channel": "Offene Incidents", "value": sum.OpenIncidents, "limitmaxerror": 0, "limitmode": 1},
			{"channel": "Fehlerhafte Live-Endpunkte", "value": sum.UnhealthyTargets, "limitmaxerror": 0, "limitmode": 1},
		},
	}
	return sum
}

func RenderPrometheusMetrics(sum MonitoringSummary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP autocert_certificates_total Anzahl verwalteter Zertifikate nach Status\n")
	fmt.Fprintf(&b, "# TYPE autocert_certificates_total gauge\n")
	fmt.Fprintf(&b, "autocert_certificates_total{state=\"valid\"} %d\n", sum.ValidCertificates)
	fmt.Fprintf(&b, "autocert_certificates_total{state=\"warning\"} %d\n", sum.ExpiringWarning)
	fmt.Fprintf(&b, "autocert_certificates_total{state=\"critical\"} %d\n", sum.ExpiringCritical)
	fmt.Fprintf(&b, "autocert_certificates_total{state=\"revoked\"} %d\n", sum.RevokedCount)
	fmt.Fprintf(&b, "# HELP autocert_min_days_remaining Kuerzeste verbleibende Zertifikatslaufzeit in Tagen\n")
	fmt.Fprintf(&b, "# TYPE autocert_min_days_remaining gauge\n")
	fmt.Fprintf(&b, "autocert_min_days_remaining %d\n", sum.MinDaysRemaining)
	fmt.Fprintf(&b, "# HELP autocert_open_incidents Aktuell offene Incidents\n")
	fmt.Fprintf(&b, "# TYPE autocert_open_incidents gauge\n")
	fmt.Fprintf(&b, "autocert_open_incidents %d\n", sum.OpenIncidents)
	fmt.Fprintf(&b, "# HELP autocert_unhealthy_endpoints Fehlerhafte Live-TLS-Endpunkte\n")
	fmt.Fprintf(&b, "# TYPE autocert_unhealthy_endpoints gauge\n")
	fmt.Fprintf(&b, "autocert_unhealthy_endpoints %d\n", sum.UnhealthyTargets)
	return b.String()
}
