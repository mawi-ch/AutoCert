package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/mawi-ch/AutoCert/docs"
	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/config"
	"github.com/mawi-ch/AutoCert/internal/i18n"
	"github.com/mawi-ch/AutoCert/internal/modules"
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

func (p *Platform) handleGetFirewallRules(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims, scope store.AccessScope) {
	matrix := BuildFirewallMatrix(p.Cfg, p.Repo, scope, p.Repo.IsWinCAEnabled(), i18n.FromRequest(r))
	writeJSON(w, http.StatusOK, matrix)
}

// BuildFirewallMatrix dynamically computes all required firewall rules
// from the server configuration and the active tenant systems; texts in the language lang.
func BuildFirewallMatrix(cfg *config.ServerConfig, repo *store.Repository, scope store.AccessScope, winCAEnabled bool, lang i18n.Lang) FirewallMatrix {
	tx := func(key string, args ...any) string { return i18n.T(lang, key, args...) }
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
	adminSrc := tx("msg.fw.src_admin")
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
	// Saved ports only apply after a restart: the matrix shows the future port as "restart_pending".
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

	// 1. Inbound AutoCert ports (zero inbound from the internet!)
	add(FirewallRule{
		Direction:   "inbound",
		Source:      adminSrc,
		Destination: host,
		PortProto:   strings.TrimPrefix(adminPort, ":") + "/TCP (HTTPS)",
		Category:    tx("msg.fw.cat_admin"),
		Purpose:     tx("msg.fw.purpose_admin"),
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
		Source:      tx("msg.fw.src_acme"),
		Destination: host,
		PortProto:   strings.TrimPrefix(enrollPort, ":") + "/TCP (HTTPS)",
		Category:    tx("msg.fw.cat_acme"),
		Purpose:     tx("msg.fw.purpose_acme"),
		Status:      status(acmeStatus, enrollPending),
	})
	add(FirewallRule{
		Direction:   "inbound",
		Source:      tx("msg.fw.src_agents"),
		Destination: host,
		PortProto:   strings.TrimPrefix(agentPort, ":") + "/TCP (HTTPS/mTLS)",
		Category:    tx("msg.fw.cat_agents"),
		Purpose:     tx("msg.fw.purpose_agents"),
		Status:      status("active", agentPending),
	})
	add(FirewallRule{
		Direction:   "inbound",
		Source:      tx("msg.fw.src_crl"),
		Destination: host,
		PortProto:   strings.TrimPrefix(crlPort, ":") + "/TCP (HTTP)",
		Category:    tx("msg.fw.cat_crl"),
		Purpose:     tx("msg.fw.purpose_crl"),
		Status:      status(crlStatus, crlPending),
	})

	winCAStatus := "disabled"
	if winCAEnabled {
		winCAStatus = "active"
	}
	add(FirewallRule{
		Direction:   "inbound",
		Source:      tx("msg.fw.src_winca"),
		Destination: host,
		PortProto:   strings.TrimPrefix(winCAPort, ":") + "/TCP (HTTPS)",
		Category:    tx("msg.fw.cat_winca"),
		Purpose:     tx("msg.fw.purpose_winca"),
		Status:      status(winCAStatus, winCAPending),
	})

	// Signed agent binaries of the server version (automatic agent updates; an offline import works without).
	add(FirewallRule{
		Direction:   "outbound",
		Source:      host,
		Destination: "github.com, release-assets.githubusercontent.com, objects.githubusercontent.com",
		PortProto:   "443/TCP (HTTPS)",
		Category:    tx("msg.fw.cat_agent_updates"),
		Purpose:     tx("msg.fw.purpose_agent_updates"),
		Status:      "active",
	})

	if repo != nil {
		// 2. Public ACME CAs (outbound)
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
				Category:    tx("msg.fw.cat_public_ca"),
				Purpose:     tx("msg.fw.purpose_public_ca", acc.Name),
				Status:      publicStatus,
			})
		}

		// 3. DNS-01 provider APIs (outbound); modules declare their fixed hosts.
		dnsSeen := map[string]bool{}
		for _, dp := range repo.ListDNSProviders(scope) {
			if dp.ProviderCode == "agent_windows_dns" {
				continue // the agent talks to the DNS server in its own network
			}
			dest := ""
			if hosts := moduleHosts(modules.KindDNS, dp.ProviderCode); len(hosts) > 0 {
				dest = strings.Join(hosts, ", ")
			}
			if dest == "" {
				dest = tx("msg.fw.dest_dns_api", dp.ProviderCode)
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
				Category:    tx("msg.fw.cat_dns"),
				Purpose:     tx("msg.fw.purpose_dns", dp.Name),
				Status:      publicStatus,
			})
		}

		// 4. Configured target systems (direct outbound vs. site relay)
		for _, tg := range repo.ListTargets(scope) {
			dest, port := extractTargetHostPort(tg.ConnectorType, tg.ConfigJSON)
			if hosts := moduleHosts(modules.KindTarget, tg.ConnectorType); len(hosts) > 0 {
				if dest != "" && !slices.Contains(hosts, dest) {
					hosts = append([]string{dest}, hosts...)
				}
				dest = strings.Join(hosts, ", ")
			}
			if dest == "" {
				dest = tx("msg.fw.dest_target")
			}
			if tg.ExecutionMode == "site_relay" {
				add(FirewallRule{
					Direction:   "site_relay",
					Source:      tx("msg.fw.src_relay"),
					Destination: dest,
					PortProto:   port,
					Category:    tx("msg.fw.cat_relay_rollout", tg.ConnectorType),
					Purpose:     tx("msg.fw.purpose_relay_rollout", tg.Name),
					Status:      "active",
				})
			} else if tg.ExecutionMode == "direct" {
				add(FirewallRule{
					Direction:   "outbound",
					Source:      host,
					Destination: dest,
					PortProto:   port,
					Category:    tx("msg.fw.cat_push", tg.ConnectorType),
					Purpose:     tx("msg.fw.purpose_push", tg.Name),
					Status:      "active",
				})
			}
		}

		// 4b. Registered external agents / site relays (purely outbound to the agent port, default :8446)
		agents := repo.ListAgents(scope)
		for _, ag := range agents {
			src := ag.Name
			if ag.Hostname != "" {
				src = fmt.Sprintf("%s (%s)", ag.Name, ag.Hostname)
			}
			cat := tx("msg.fw.cat_agent")
			purpose := tx("msg.fw.purpose_agent")
			if ag.IsSiteRelay {
				cat = tx("msg.fw.src_relay")
				purpose = tx("msg.fw.purpose_relay_agent")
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

		// 5. Monitored TLS endpoints (outbound)
		for _, ep := range repo.ListEndpoints(scope) {
			add(FirewallRule{
				Direction:   "outbound",
				Source:      host,
				Destination: ep.Host,
				PortProto:   fmt.Sprintf("%d/TCP (%s)", ep.Port, strings.ToUpper(ep.Protocol)),
				Category:    tx("msg.fw.cat_monitoring"),
				Purpose:     tx("msg.fw.purpose_monitoring", ep.Name),
				Status:      "active",
			})
		}

		// 6. Alert channels & SSO (outbound)
		if scope.TenantID != "" {
			if ac := repo.GetAlertConfig(scope, scope.TenantID); ac != nil {
				if ac.TeamsWebhookURL != "" {
					if u, err := url.Parse(ac.TeamsWebhookURL); err == nil && u.Host != "" {
						add(FirewallRule{Direction: "outbound", Source: host, Destination: u.Host, PortProto: "443/TCP (HTTPS)", Category: tx("msg.fw.cat_alert_teams"), Purpose: tx("msg.fw.purpose_alert_teams"), Status: "active"})
					}
				}
				if ac.TicketHookURL != "" {
					if u, err := url.Parse(ac.TicketHookURL); err == nil && u.Host != "" {
						add(FirewallRule{Direction: "outbound", Source: host, Destination: u.Host, PortProto: "443/TCP (HTTPS)", Category: tx("msg.fw.cat_alert_psa"), Purpose: tx("msg.fw.purpose_alert_psa"), Status: "active"})
					}
				}
				if ac.SMTPHostPort != "" {
					add(FirewallRule{Direction: "outbound", Source: host, Destination: ac.SMTPHostPort, PortProto: "25/587/TCP (SMTP)", Category: tx("msg.fw.cat_alert_mail"), Purpose: tx("msg.fw.purpose_alert_mail"), Status: "active"})
				}
				if ac.M365Enabled {
					add(FirewallRule{Direction: "outbound", Source: host, Destination: "login.microsoftonline.com", PortProto: "443/TCP (HTTPS)", Category: tx("msg.fw.cat_alert_m365_oauth"), Purpose: tx("msg.fw.purpose_alert_m365_oauth"), Status: "active"})
					add(FirewallRule{Direction: "outbound", Source: host, Destination: "graph.microsoft.com", PortProto: "443/TCP (HTTPS)", Category: tx("msg.fw.cat_alert_m365_graph"), Purpose: tx("msg.fw.purpose_alert_m365_graph"), Status: "active"})
				}
			}
		}
		if sso := repo.GetSSOConfig(); sso != nil {
			if sso.ADEnabled && sso.ADLDAPSHostPort != "" {
				add(FirewallRule{Direction: "outbound", Source: host, Destination: sso.ADLDAPSHostPort, PortProto: "636/TCP (LDAPS)", Category: tx("msg.fw.cat_id_ad"), Purpose: tx("msg.fw.purpose_id_ad"), Status: "active"})
			}
			if sso.EntraEnabled {
				add(FirewallRule{Direction: "outbound", Source: host, Destination: "login.microsoftonline.com", PortProto: "443/TCP (HTTPS)", Category: tx("msg.fw.cat_id_entra"), Purpose: tx("msg.fw.purpose_id_entra"), Status: "active"})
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
	return "", "443/TCP"
}

// moduleHosts returns the fixed hosts of an active module (nil for built-in types).
func moduleHosts(kind, code string) []string {
	id, ok := modules.IDFromCode(code)
	if !ok {
		return nil
	}
	m, ok := modules.Lookup(kind, id)
	if !ok {
		return nil
	}
	return m.Hosts()
}
