package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/mawi-ch/AutoCert/docs"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	"github.com/mawi-ch/AutoCert/internal/store"
	"github.com/mawi-ch/AutoCert/internal/version"
)

func (p *Platform) handleGetSystemDocs(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims) {
	lang := docs.NormalizeLang(r.URL.Query().Get("lang"))
	changelog, chapters := docs.LoadAllForLang(lang)
	writeJSON(w, http.StatusOK, map[string]any{
		"version":   version.Version,
		"lang":      lang,
		"changelog": changelog,
		"chapters":  chapters,
	})
}

type FirewallRule struct {
	ID          string `json:"id"`
	Direction   string `json:"direction"` // inbound, outbound, site_relay
	Source      string `json:"source"`
	Destination string `json:"destination"`
	PortProto   string `json:"port_proto"`
	Category    string `json:"category"`
	Purpose     string `json:"purpose"`
	Status      string `json:"status"` // active, disabled
}

type FirewallMatrix struct {
	ServerHost         string         `json:"server_host"`
	PublicACMEEnabled  bool           `json:"public_acme_enabled"`
	InternalPKIEnabled bool           `json:"internal_pki_enabled"`
	WinCAEnabled       bool           `json:"win_ca_enabled"`
	InboundCount       int            `json:"inbound_count"`
	OutboundCount      int            `json:"outbound_count"`
	RelayCount         int            `json:"relay_count"`
	AgentsCount        int            `json:"agents_count"`
	Rules              []FirewallRule `json:"rules"`
}

func (p *Platform) handleGetFirewallRules(w http.ResponseWriter, _ *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	matrix := BuildFirewallMatrix(p.Cfg, p.Repo, scope, p.Repo.IsWinCAEnabled())
	writeJSON(w, http.StatusOK, matrix)
}

// BuildFirewallMatrix berechnet dynamisch alle erforderlichen Firewall-Freischaltungen
// aus der Server-Konfiguration und den aktiven Mandanten-Systemen.
func BuildFirewallMatrix(cfg *config.ServerConfig, repo *store.Repository, scope store.AccessScope, winCAEnabled bool) FirewallMatrix {
	publicACMEEnabled := true
	internalPKIEnabled := true
	var stored store.SystemRuntimeSettings
	if repo != nil {
		sys := repo.GetSystemSettings(store.SystemRuntimeSettings{
			PublicACMEEnabled:  true,
			InternalPKIEnabled: true,
			WinCAEnabled:       winCAEnabled,
		})
		publicACMEEnabled = sys.PublicACMEEnabled
		internalPKIEnabled = sys.InternalPKIEnabled
		stored = sys
	}
	host := "autocert-server"
	adminPort := ":8443"
	enrollPort := ":8444"
	crlPort := ":8080"
	var allowlist []string
	if cfg != nil {
		if cfg.BaseDomain != "" {
			host = cfg.BaseDomain
		}
		if cfg.AdminListenAddr != "" {
			adminPort = cfg.AdminListenAddr
		}
		if cfg.EnrollListenAddr != "" {
			enrollPort = cfg.EnrollListenAddr
		}
		if cfg.CRLListenAddr != "" {
			crlPort = cfg.CRLListenAddr
		}
		for _, n := range cfg.AdminIPAllowlist {
			allowlist = append(allowlist, n.String())
		}
	}
	adminSrc := "Management-Netz / VPN (IP-Allowlist)"
	if len(allowlist) > 0 {
		adminSrc = strings.Join(allowlist, ", ")
	}

	agentPort := ":8446"
	winCAPort := ":8445"
	if cfg != nil && cfg.AgentListenAddr != "" {
		agentPort = cfg.AgentListenAddr
	}
	if cfg != nil && cfg.WinCAListenAddr != "" {
		winCAPort = cfg.WinCAListenAddr
	}
	// Gespeicherte Ports gelten erst nach einem Neustart: die Matrix zeigt den künftigen Port als "restart_pending".
	pending := func(running *string, storedAddr string) bool {
		if storedAddr == "" || storedAddr == *running {
			return false
		}
		*running = storedAddr
		return true
	}
	adminPending := pending(&adminPort, stored.AdminListenAddr)
	enrollPending := pending(&enrollPort, stored.EnrollListenAddr)
	crlPending := pending(&crlPort, stored.CRLListenAddr)
	agentPending := pending(&agentPort, stored.AgentListenAddr)
	winCAPending := pending(&winCAPort, stored.WinCAListenAddr)
	status := func(base string, isPending bool) string {
		if isPending && base == "active" {
			return "restart_pending"
		}
		return base
	}

	rules := make([]FirewallRule, 0)
	add := func(r FirewallRule) {
		r.ID = fmt.Sprintf("fw-%03d", len(rules)+1)
		rules = append(rules, r)
	}

	// 1. Eingehende AutoCert-Ports (Zero-Inbound vom Internet!)
	add(FirewallRule{
		Direction:   "inbound",
		Source:      adminSrc,
		Destination: host,
		PortProto:   strings.TrimPrefix(adminPort, ":") + "/TCP (HTTPS)",
		Category:    "Admin WebGUI & CLI",
		Purpose:     "Verwaltungsoberfläche & REST-API (durch IP-Allowlist & MFA geschützt)",
		Status:      status("active", adminPending),
	})
	acmeStatus := "disabled"
	if publicACMEEnabled || internalPKIEnabled {
		acmeStatus = "active"
	}
	crlStatus := "disabled"
	if internalPKIEnabled {
		crlStatus = "active"
	}
	publicStatus := "disabled"
	if publicACMEEnabled {
		publicStatus = "active"
	}

	add(FirewallRule{
		Direction:   "inbound",
		Source:      "Interne Server / NAS / Clients (LAN/VPN)",
		Destination: host,
		PortProto:   strings.TrimPrefix(enrollPort, ":") + "/TCP (HTTPS)",
		Category:    "ACME Server (Intern & Public-Proxy)",
		Purpose:     "RFC-8555 ACME-Server (Synology/win-acme/Certbot) ohne Internet-Freigabe",
		Status:      status(acmeStatus, enrollPending),
	})
	add(FirewallRule{
		Direction:   "inbound",
		Source:      "AutoCert-Agenten & Site-Relays (LAN/VPN)",
		Destination: host,
		PortProto:   strings.TrimPrefix(agentPort, ":") + "/TCP (HTTPS/mTLS)",
		Category:    "Agent & Site-Relay mTLS",
		Purpose:     "Ausgehendes Agent-Polling & Site-Relay Job-Abruf (getrennt vom ACME-Port)",
		Status:      status("active", agentPending),
	})
	add(FirewallRule{
		Direction:   "inbound",
		Source:      "Alle Domänen-Clients / Firewalls / AD",
		Destination: host,
		PortProto:   strings.TrimPrefix(crlPort, ":") + "/TCP (HTTP)",
		Category:    "CRL & OCSP (Read-Only)",
		Purpose:     "RFC-5280 Sperrlisten (.crl/.pem/.json/.csv) & RFC-6960 OCSP",
		Status:      status(crlStatus, crlPending),
	})

	winCAStatus := "disabled"
	if winCAEnabled {
		winCAStatus = "active"
	}
	add(FirewallRule{
		Direction:   "inbound",
		Source:      "Windows Domain-Clients & DC (LAN)",
		Destination: host,
		PortProto:   strings.TrimPrefix(winCAPort, ":") + "/TCP (HTTPS)",
		Category:    "Windows CA / AD Auto-Enrollment",
		Purpose:     "Modulares CEP/CES (MS-XCEP/MS-WSTEP) & GPO Auto-Enrollment (nur bei aktivem Modul)",
		Status:      status(winCAStatus, winCAPending),
	})

	if repo != nil {
		// 2. Öffentliche ACME CAs (Ausgehend)
		acmeSeen := map[string]bool{}
		for _, acc := range repo.ListACMEAccounts(scope) {
			u, err := url.Parse(acc.DirectoryURL)
			if err != nil || u.Host == "" || acmeSeen[u.Host] {
				continue
			}
			acmeSeen[u.Host] = true
			add(FirewallRule{
				Direction:   "outbound",
				Source:      host,
				Destination: u.Host,
				PortProto:   "443/TCP (HTTPS)",
				Category:    "Public ACME CA",
				Purpose:     fmt.Sprintf("Zertifikatsbestellung (%s)", acc.Name),
				Status:      publicStatus,
			})
		}

		// 3. DNS-01 Provider APIs (Ausgehend)
		dnsEndpoints := map[string]string{
			"infomaniak": "api.infomaniak.com",
			"exoscale":   "api-ch-dk-2.exoscale.com",
			"cloudflare": "api.cloudflare.com",
			"hetzner":    "dns.hetzner.com",
			"ionos":      "api.hosting.ionos.com",
			"netcup":     "ccp.netcup.net",
			"azure_dns":  "management.azure.com",
		}
		dnsSeen := map[string]bool{}
		for _, dp := range repo.ListDNSProviders(scope) {
			dest := dnsEndpoints[dp.ProviderCode]
			if dest == "" {
				dest = "DNS-Provider API (" + dp.ProviderCode + ")"
			}
			if dnsSeen[dest] {
				continue
			}
			dnsSeen[dest] = true
			add(FirewallRule{
				Direction:   "outbound",
				Source:      host,
				Destination: dest,
				PortProto:   "443/TCP (HTTPS)",
				Category:    "DNS-01 Challenge",
				Purpose:     fmt.Sprintf("Automatisches TXT-Record Setzen (%s)", dp.Name),
				Status:      publicStatus,
			})
		}

		// 4. Konfigurierte Zielsysteme (Direct Outbound vs. Site-Relay)
		for _, tg := range repo.ListTargets(scope) {
			dest, port := extractTargetHostPort(tg.ConnectorType, tg.ConfigJSON)
			if tg.ExecutionMode == "site_relay" {
				add(FirewallRule{
					Direction:   "site_relay",
					Source:      "Site-Relay-Agent (anderes Netz)",
					Destination: dest,
					PortProto:   port,
					Category:    "Site-Relay Rollout (" + tg.ConnectorType + ")",
					Purpose:     fmt.Sprintf("Lokales Zertifikats-Deployment auf %s (über Site-Relay)", tg.Name),
					Status:      "active",
				})
			} else if tg.ExecutionMode == "direct" {
				add(FirewallRule{
					Direction:   "outbound",
					Source:      host,
					Destination: dest,
					PortProto:   port,
					Category:    "Zielsystem Push (" + tg.ConnectorType + ")",
					Purpose:     fmt.Sprintf("Direktes Zertifikats-Deployment auf %s", tg.Name),
					Status:      "active",
				})
			}
		}

		// 4b. Registrierte externe Agenten / Site-Relays (rein ausgehend zum Agent-Port, Standard :8446)
		agents := repo.ListAgents(scope)
		for _, ag := range agents {
			src := ag.Name
			if ag.Hostname != "" {
				src = fmt.Sprintf("%s (%s)", ag.Name, ag.Hostname)
			}
			cat := "Externer Agent (mTLS)"
			purpose := "Holt lokale Zertifikate rein ausgehend ab (keine eingehenden Ports auf dem Client)"
			if ag.IsSiteRelay {
				cat = "Site-Relay-Agent (anderes Netz)"
				purpose = "Pollt rein ausgehend :8446 und verteilt Zertifikate/CRLs im lokalen Netz (Segment, Filiale, auch ohne VPN)"
			}
			add(FirewallRule{
				Direction:   "inbound",
				Source:      src,
				Destination: host,
				PortProto:   strings.TrimPrefix(agentPort, ":") + "/TCP (HTTPS/mTLS)",
				Category:    cat,
				Purpose:     purpose,
				Status:      "active",
			})
		}

		// 5. Überwachte TLS-Endpunkte (Ausgehend)
		for _, ep := range repo.ListEndpoints(scope) {
			add(FirewallRule{
				Direction:   "outbound",
				Source:      host,
				Destination: ep.Host,
				PortProto:   fmt.Sprintf("%d/TCP (%s)", ep.Port, strings.ToUpper(ep.Protocol)),
				Category:    "Live-TLS Monitoring",
				Purpose:     fmt.Sprintf("Aktive Zertifikatsprüfung (%s)", ep.Name),
				Status:      "active",
			})
		}

		// 6. Alarmkanäle & SSO (Ausgehend)
		if scope.TenantID != "" {
			if ac := repo.GetAlertConfig(scope, scope.TenantID); ac != nil {
				if ac.TeamsWebhookURL != "" {
					if u, err := url.Parse(ac.TeamsWebhookURL); err == nil && u.Host != "" {
						add(FirewallRule{Direction: "outbound", Source: host, Destination: u.Host, PortProto: "443/TCP (HTTPS)", Category: "Alerting (Teams)", Purpose: "Microsoft Teams Adaptive Card Benachrichtigungen", Status: "active"})
					}
				}
				if ac.TicketHookURL != "" {
					if u, err := url.Parse(ac.TicketHookURL); err == nil && u.Host != "" {
						add(FirewallRule{Direction: "outbound", Source: host, Destination: u.Host, PortProto: "443/TCP (HTTPS)", Category: "Alerting (PSA)", Purpose: "PSA / Ticketsystem Webhook", Status: "active"})
					}
				}
				if ac.SMTPHostPort != "" {
					add(FirewallRule{Direction: "outbound", Source: host, Destination: ac.SMTPHostPort, PortProto: "25/587/TCP (SMTP)", Category: "Alerting (E-Mail)", Purpose: "SMTP-Alarmversand", Status: "active"})
				}
				if ac.M365Enabled {
					add(FirewallRule{Direction: "outbound", Source: host, Destination: "login.microsoftonline.com", PortProto: "443/TCP (HTTPS)", Category: "Alerting (M365 OAuth2)", Purpose: "Microsoft Entra ID OAuth2 Token für Graph Mail.Send", Status: "active"})
					add(FirewallRule{Direction: "outbound", Source: host, Destination: "graph.microsoft.com", PortProto: "443/TCP (HTTPS)", Category: "Alerting (M365 Graph)", Purpose: "Microsoft 365 Mailversand über Graph API (ohne Basic Auth)", Status: "active"})
				}
			}
		}
		if sso := repo.GetSSOConfig(); sso != nil {
			if sso.ADEnabled && sso.ADLDAPSHostPort != "" {
				add(FirewallRule{Direction: "outbound", Source: host, Destination: sso.ADLDAPSHostPort, PortProto: "636/TCP (LDAPS)", Category: "Identity (AD)", Purpose: "Active Directory LDAPS Authentifizierung", Status: "active"})
			}
			if sso.EntraEnabled {
				add(FirewallRule{Direction: "outbound", Source: host, Destination: "login.microsoftonline.com", PortProto: "443/TCP (HTTPS)", Category: "Identity (Entra ID)", Purpose: "Microsoft Entra ID OIDC / PKCE Login", Status: "active"})
			}
		}
	}

	m := FirewallMatrix{
		ServerHost:         host,
		PublicACMEEnabled:  publicACMEEnabled,
		InternalPKIEnabled: internalPKIEnabled,
		WinCAEnabled:       winCAEnabled,
		AgentsCount:        0,
		Rules:              rules,
	}
	if repo != nil {
		m.AgentsCount = len(repo.ListAgents(scope))
	}
	for _, r := range rules {
		switch r.Direction {
		case "inbound":
			if r.Status == "active" {
				m.InboundCount++
			}
		case "outbound":
			m.OutboundCount++
		case "site_relay":
			m.RelayCount++
		}
	}
	return m
}

func extractTargetHostPort(connectorType string, rawCfg json.RawMessage) (dest, portProto string) {
	var m map[string]any
	_ = json.Unmarshal(rawCfg, &m)
	if baseURL, ok := m["base_url"].(string); ok && baseURL != "" {
		if u, err := url.Parse(baseURL); err == nil && u.Host != "" {
			p := u.Port()
			if p == "" {
				p = "443"
			}
			return u.Hostname(), p + "/TCP (HTTPS)"
		}
	}
	if uStr, ok := m["url"].(string); ok && uStr != "" {
		if u, err := url.Parse(uStr); err == nil && u.Host != "" {
			p := u.Port()
			if p == "" {
				p = "443"
			}
			return u.Hostname(), p + "/TCP (HTTPS)"
		}
	}
	if h, ok := m["host"].(string); ok && h != "" {
		if strings.HasPrefix(connectorType, "ssh_") {
			p := "22"
			if pNum, okP := m["port"].(float64); okP && pNum > 0 {
				p = fmt.Sprintf("%d", int(pNum))
			}
			return h, p + "/TCP (SSH)"
		}
		if connectorType == "winrm" || connectorType == "winrm_jea" {
			p := "5986"
			if pNum, okP := m["port"].(float64); okP && pNum > 0 {
				p = fmt.Sprintf("%d", int(pNum))
			}
			return h, p + "/TCP (WinRM HTTPS)"
		}
		return h, "443/TCP"
	}
	return "konfiguriertes Zielsystem", "443/TCP"
}
