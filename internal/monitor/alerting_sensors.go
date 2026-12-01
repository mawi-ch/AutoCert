package monitor

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"time"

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
func (a *AlertDispatcher) ReportProblem(ctx context.Context, scope store.AccessScope, tenantID, dedupKey, severity, title, details string) (*store.Incident, error) {
	inc, created, err := a.repo.UpsertIncident(scope, &store.Incident{
		TenantID: tenantID,
		DedupKey: dedupKey,
		Severity: severity,
		Title:    title,
		Details:  details,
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

func (a *AlertDispatcher) dispatchEvent(ctx context.Context, eventType string, inc *store.Incident) {
	teamsURL := a.TeamsWebhookURL
	ticketURL := a.TicketHookURL
	ticketKey := a.TicketHMACKey
	smtpHost := a.SMTPHostPort
	smtpFrom := a.SMTPFrom
	smtpTo := a.SMTPTo

	if a.repo != nil && inc.TenantID != "" {
		if cfg := a.repo.GetAlertConfig(store.AccessScope{IsSuperAdmin: true}, inc.TenantID); cfg != nil {
			if cfg.TeamsWebhookURL != "" {
				teamsURL = cfg.TeamsWebhookURL
			}
			if cfg.TicketHookURL != "" {
				ticketURL = cfg.TicketHookURL
			}
			if cfg.TicketHMACKey != "" {
				ticketKey = cfg.TicketHMACKey
			}
			if cfg.SMTPHostPort != "" {
				smtpHost = cfg.SMTPHostPort
			}
			if cfg.SMTPFrom != "" {
				smtpFrom = cfg.SMTPFrom
			}
			if len(cfg.SMTPTo) > 0 {
				smtpTo = cfg.SMTPTo
			}
		}
	}

	// 1. PSA / Ticketsystem Webhook (mit Korrelations-ID & HMAC-SHA256 Signatur)
	if ticketURL != "" {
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
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ticketURL, bytes.NewReader(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if ticketKey != "" {
				mac := hmac.New(sha256.New, []byte(ticketKey))
				mac.Write(payload)
				req.Header.Set("X-AutoCert-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
			}
			if resp, dErr := (&http.Client{Timeout: 10 * time.Second}).Do(req); dErr == nil {
				resp.Body.Close()
			}
		}
	}

	// 2. Microsoft Teams Workflow / Adaptive Card Webhook
	if teamsURL != "" {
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
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, teamsURL, bytes.NewReader(card))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			if resp, dErr := (&http.Client{Timeout: 10 * time.Second}).Do(req); dErr == nil {
				resp.Body.Close()
			}
		}
	}

	// 3. Klassischer SMTP-Alarm
	if smtpHost != "" && len(smtpTo) > 0 {
		subject := fmt.Sprintf("Subject: [AutoCert %s] %s (%s)\r\n\r\n%s\r\n", strings.ToUpper(inc.Severity), inc.Title, eventType, inc.Details)
		_ = smtp.SendMail(smtpHost, nil, smtpFrom, smtpTo, []byte(subject))
	}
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
