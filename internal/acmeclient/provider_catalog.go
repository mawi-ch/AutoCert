package acmeclient

// ProviderField describes a typed form field for the web UI (no raw JSON needed).
type ProviderField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Secret      bool   `json:"secret"`
	Required    bool   `json:"required"`
}

// ProviderTemplate provides metadata, input fields and Swiss control panel steps for DNS-01.
type ProviderTemplate struct {
	Code       string          `json:"code"`
	Name       string          `json:"name"`
	Region     string          `json:"region"` // "CH", "DACH", "GLOBAL"
	Mode       string          `json:"mode"`   // "native_api" or "cname_guide"
	Summary    string          `json:"summary"`
	PanelSteps []string        `json:"panel_steps,omitempty"`
	Fields     []ProviderField `json:"fields"`
	Module     bool            `json:"module,omitempty"` // provided by an extension module
}

// GetProviderTemplates returns all Swiss (CH), DACH and global DNS-01 templates.
func GetProviderTemplates() []ProviderTemplate {
	return []ProviderTemplate{
		// ==================== SCHWEIZER ANBIETER (CH) ====================
		{
			Code:    "exoscale",
			Name:    "Exoscale Cloud DNS (CH – Zürich / Genf)",
			Region:  "CH",
			Mode:    "native_api",
			Summary: "Direkte Schweizer Cloud-DNS-API v2 (Zonen ch-dk-2 Zürich & ch-gva-2 Genf) mit EXO2-HMAC-SHA256 Signierung.",
			PanelSteps: []string{
				"Im Exoscale Portal unter IAM -> API Keys einen eingeschränkten Key nur für den Dienst 'dns' erstellen.",
				"Die UUID der DNS-Domain aus dem Exoscale Portal kopieren und unten einfügen.",
			},
			Fields: []ProviderField{
				{Key: "api_key", Label: "Exoscale IAM API Key", Placeholder: "EXO...", Secret: false, Required: true},
				{Key: "api_secret", Label: "Exoscale API Secret", Placeholder: "...", Secret: true, Required: true},
				{Key: "domain_id", Label: "Exoscale DNS Domain UUID", Placeholder: "f47ac10b-58cc-...", Secret: false, Required: true},
				{Key: "zone_endpoint", Label: "Exoscale API Endpoint", Placeholder: "https://api-ch-dk-2.exoscale.com", Secret: false, Required: false},
			},
		},
		{
			Code:    "ch_cname_hostpoint",
			Name:    "Hostpoint (CH – via CNAME-Delegation)",
			Region:  "CH",
			Mode:    "cname_guide",
			Summary: "Empfohlener Sicherheitsstandard für Hostpoint-Domains: Einmaliger CNAME im Hostpoint Control Panel auf deine API-Challenge-Zone.",
			PanelSteps: []string{
				"Im Hostpoint Control Panel -> Domains -> [Deine Domain] -> DNS-Zone bearbeiten öffnen.",
				"Neuen Eintrag hinzufügen: Typ = CNAME, Hostname = _acme-challenge, Ziel = siehe berechneten CNAME-Zielwert unten.",
				"Die eigentliche TXT-Ausstellung erfolgt vollautomatisch über einen deiner API-Provider (z. B. Infomaniak, Cloudflare oder Exoscale) mit gesetztem Feld 'Isolierte CNAME-Challenge-Zone'.",
			},
			Fields: []ProviderField{},
		},
		{
			Code:    "ch_cname_cyon",
			Name:    "cyon (CH – my.cyon.ch via CNAME-Delegation)",
			Region:  "CH",
			Mode:    "cname_guide",
			Summary: "Sichere Anbindung von cyon-Kundendomains ohne Herausgabe des my.cyon.ch Hauptlogins.",
			PanelSteps: []string{
				"In my.cyon.ch anmelden -> Webhosting -> DNS-Editor -> Domain auswählen.",
				"CNAME-Record anlegen: Name = _acme-challenge, TTL = 600, Ziel = berechnetes Challenge-Ziel unten (mit abschliessendem Punkt falls gefordert).",
				"Danach mit dem Live-Prüfbutton unten kontrollieren, ob der CNAME aktiv aufgelöst wird.",
			},
			Fields: []ProviderField{},
		},
		{
			Code:    "ch_cname_metanet",
			Name:    "Metanet (CH – via CNAME-Delegation)",
			Region:  "CH",
			Mode:    "cname_guide",
			Summary: "Einmalige CNAME-Hinterlegung in der Metanet DNS-Verwaltung für vollautomatische Wildcard- & Einzelzertifikate.",
			PanelSteps: []string{
				"Im Metanet Control Panel die DNS-Einstellungen der Kundendomain öffnen.",
				"Neuen CNAME-Eintrag erfassen: Subdomain = _acme-challenge, Ziel = berechneter Delegations-FQDN unten.",
			},
			Fields: []ProviderField{},
		},
		{
			Code:    "ch_cname_hoststar",
			Name:    "Hoststar (CH – MyPanel via CNAME-Delegation)",
			Region:  "CH",
			Mode:    "cname_guide",
			Summary: "Einmaliger CNAME im Hoststar MyPanel -> Domain -> DNS-Einstellungen.",
			PanelSteps: []string{
				"Im Hoststar MyPanel -> Domain -> DNS-Einstellungen der gewünschten Domain öffnen.",
				"Eintrag hinzufügen: Host = _acme-challenge, Typ = CNAME, Wert = berechneter Delegations-FQDN unten.",
			},
			Fields: []ProviderField{},
		},
		{
			Code:    "ch_cname_swisscom",
			Name:    "Swisscom / SWITCH (CH – via CNAME-Delegation)",
			Region:  "CH",
			Mode:    "cname_guide",
			Summary: "Für Swisscom HomepageTool / Enterprise DNS verwaltete Zonen ohne direkte ACME-API.",
			PanelSteps: []string{
				"Im Swisscom Kundencenter / Enterprise DNS Portal den DNS-Eintrag für die Domain bearbeiten.",
				"CNAME anlegen: _acme-challenge -> berechneter Delegations-FQDN deiner Challenge-Zone.",
			},
			Fields: []ProviderField{},
		},

		// ==================== DACH & GLOBAL NATIVE APIs ====================
		{
			Code:    "rfc2136",
			Name:    "RFC 2136 Dynamic DNS (BIND9 / Windows DNS mit TSIG)",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Standardisiertes DNS-UPDATE-Protokoll (Port 53 + HMAC-SHA256 TSIG) für eigene Nameserver.",
			PanelSteps: []string{
				"Auf dem Nameserver einen TSIG-Schlüssel anlegen (BIND: tsig-keygen -a hmac-sha256 autocert-tsig) und ihm nur 'update-policy' für _acme-challenge-Einträge der Zone erlauben.",
				"Das Geheimnis wird hier als Hex erwartet: base64 -d | xxd -p wandelt den BIND-Wert um.",
			},
			Fields: []ProviderField{
				{Key: "nameserver", Label: "Autoritativer Nameserver (IP:Port)", Placeholder: "195.186.1.10:53", Secret: false, Required: true},
				{Key: "zone", Label: "DNS-Zone", Placeholder: "acme-auth.firma.ch", Secret: false, Required: true},
				{Key: "tsig_key_name", Label: "TSIG Key Name", Placeholder: "autocert-tsig.", Secret: false, Required: true},
				{Key: "tsig_secret_hex", Label: "TSIG Secret (Hex)", Placeholder: "a1b2c3...", Secret: true, Required: true},
			},
		},
		{
			Code:    "agent_windows_dns",
			Name:    "Windows DNS über den AutoCert-Agent",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Ein Windows-Agent im internen Netz setzt den TXT-Eintrag mit dem PowerShell-Modul DnsServer – ohne offenen Port 53 und ohne TSIG.",
			PanelSteps: []string{
				"Den Agent auf einem DNS-Server oder einem Server mit den RSAT-DNS-Tools installieren (Verteilung › Agenten).",
				"Das Dienstkonto des Agents braucht Schreibrechte auf die Zone (Gruppe DnsAdmins oder delegierte Rechte nur für _acme-challenge).",
			},
			Fields: []ProviderField{
				{Key: "agent_id", Label: "Agent-ID", Placeholder: "ID aus Verteilung › Agenten", Secret: false, Required: true},
				{Key: "zone", Label: "DNS-Zone", Placeholder: "firma.ch", Secret: false, Required: true},
				{Key: "dns_server", Label: "DNS-Server (leer = lokal)", Placeholder: "dc01.firma.ch", Secret: false, Required: false},
			},
		},
		{
			Code:    "webhook",
			Name:    "Eigener Signierter Webhook (Custom Registrar)",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Ruft ein eigenes internes Skript / Gateway mit HMAC-SHA256-Signatur auf.",
			PanelSteps: []string{
				"Der Webhook erhält per POST JSON mit fqdn und value und muss den TXT-Eintrag setzen bzw. wieder löschen.",
				"Mit HMAC-Secret signiert AutoCert jede Anfrage im Header X-AutoCert-Signature (sha256=<HMAC-SHA256 des Bodys als Hex>).",
			},
			Fields: []ProviderField{
				{Key: "present_url", Label: "Present URL (POST)", Placeholder: "https://dns-hook.intern/present", Secret: false, Required: true},
				{Key: "cleanup_url", Label: "Cleanup URL (POST)", Placeholder: "https://dns-hook.intern/cleanup", Secret: false, Required: true},
				{Key: "hmac_secret", Label: "HMAC-SHA256 Secret", Placeholder: "...", Secret: true, Required: false},
			},
		},
	}
}
