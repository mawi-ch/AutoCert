package acmeclient

// ProviderField beschreibt ein typisiertes Formularfeld für das WebGUI (kein Roh-JSON nötig).
type ProviderField struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Secret      bool   `json:"secret"`
	Required    bool   `json:"required"`
}

// ProviderTemplate liefert Metadaten, Eingabefelder und Schweizer Control-Panel-Schritte für DNS-01.
type ProviderTemplate struct {
	Code       string          `json:"code"`
	Name       string          `json:"name"`
	Region     string          `json:"region"` // "CH", "DACH", "GLOBAL"
	Mode       string          `json:"mode"`   // "native_api" oder "cname_guide"
	Summary    string          `json:"summary"`
	PanelSteps []string        `json:"panel_steps,omitempty"`
	Fields     []ProviderField `json:"fields"`
}

// GetProviderTemplates gibt alle Schweizer (CH), DACH- und globalen DNS-01-Vorlagen zurück.
func GetProviderTemplates() []ProviderTemplate {
	return []ProviderTemplate{
		// ==================== SCHWEIZER ANBIETER (CH) ====================
		{
			Code:    "infomaniak",
			Name:    "Infomaniak DNS (CH)",
			Region:  "CH",
			Mode:    "native_api",
			Summary: "Direkte REST-API v2 (Genf/Winterthur) – ideal für Hauptzonen oder als isolierte Schweizer CNAME-Challenge-Zone.",
			PanelSteps: []string{
				"Im Infomaniak Manager unter Konto -> API-Token ein neues Token mit Berechtigung 'domain' (dns:read / dns:write) erstellen.",
				"Domainname der verwalteten Zone (z. B. firma.ch oder acme-auth.firma.ch) unten eintragen.",
			},
			Fields: []ProviderField{
				{Key: "api_token", Label: "Infomaniak API Access Token", Placeholder: "eyJ0eXAiOiJKV1Qi...", Secret: true, Required: true},
				{Key: "zone_name", Label: "Zonen-Name (Domain)", Placeholder: "firma.ch", Secret: false, Required: true},
			},
		},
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
			Code:    "cloudflare",
			Name:    "Cloudflare DNS (API v4)",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Weltweit schnellste Anycast-Propagation – ideal sowohl direkt als auch als kostenlose CNAME-Challenge-Zone.",
			PanelSteps: []string{
				"Im Cloudflare-Dashboard unter Mein Profil -> API-Token ein Token mit der Vorlage 'Zone-DNS bearbeiten' erstellen und auf die eine Zone beschränken.",
				"Die Zonen-ID steht in der Übersicht der Domain rechts unter 'API'.",
			},
			Fields: []ProviderField{
				{Key: "api_token", Label: "Cloudflare Scoped API Token (Zone:DNS:Edit)", Placeholder: "cf_...", Secret: true, Required: true},
				{Key: "zone_id", Label: "Cloudflare Zone ID (32 Zeichen)", Placeholder: "023e105f4ecef8ad9ca31a8372d0c353", Secret: false, Required: true},
			},
		},
		{
			Code:    "azure",
			Name:    "Microsoft Azure DNS",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Direkte Anbindung an Azure Public DNS Zones per Managed Identity / Service Principal Token.",
			PanelSteps: []string{
				"Einen Service Principal (App-Registrierung) anlegen und ihm auf der DNS-Zone nur die Rolle 'DNS Zone Contributor' geben.",
				"Ein Zugriffstoken für https://management.azure.com/ beziehen (z. B. az account get-access-token) – es läuft nach etwa einer Stunde ab und muss erneuert werden.",
			},
			Fields: []ProviderField{
				{Key: "subscription_id", Label: "Azure Subscription ID", Placeholder: "00000000-0000-...", Secret: false, Required: true},
				{Key: "resource_group", Label: "Resource Group", Placeholder: "rg-dns-prod", Secret: false, Required: true},
				{Key: "zone_name", Label: "DNS Zone Name", Placeholder: "firma.ch", Secret: false, Required: true},
				{Key: "bearer_token", Label: "OAuth2 Bearer Token", Placeholder: "eyJ0eXAi...", Secret: true, Required: true},
			},
		},
		{
			Code:    "hetzner",
			Name:    "Hetzner DNS Console (DACH)",
			Region:  "DACH",
			Mode:    "native_api",
			Summary: "Direkte Hetzner DNS REST-API für Domains und dedizierte Challenge-Subzonen.",
			PanelSteps: []string{
				"In der Hetzner DNS Console unter API-Token ein neues Token erstellen.",
				"Die Zonen-ID steht in der Adresszeile der Zone (dns.hetzner.com/zone/<ID>).",
			},
			Fields: []ProviderField{
				{Key: "api_token", Label: "Hetzner Auth-API-Token", Placeholder: "...", Secret: true, Required: true},
				{Key: "zone_id", Label: "Hetzner Zone ID", Placeholder: "...", Secret: false, Required: true},
				{Key: "zone_name", Label: "Zonen-Name", Placeholder: "firma.de", Secret: false, Required: true},
			},
		},
		{
			Code:    "ionos",
			Name:    "IONOS Cloud / Hosting DNS (DACH)",
			Region:  "DACH",
			Mode:    "native_api",
			Summary: "Offizielle IONOS Developer DNS API v1 (X-API-Key: prefix.secret).",
			PanelSteps: []string{
				"Im IONOS Developer-Portal einen API-Key erstellen; er besteht aus Präfix und Geheimnis (präfix.geheimnis).",
				"Die Zonen-UUID über GET https://api.hosting.ionos.com/dns/v1/zones ermitteln.",
			},
			Fields: []ProviderField{
				{Key: "api_key", Label: "IONOS API Key (publicprefix.secret)", Placeholder: "prefix.secret", Secret: true, Required: true},
				{Key: "zone_id", Label: "IONOS Zone UUID", Placeholder: "...", Secret: false, Required: true},
			},
		},
		{
			Code:    "netcup",
			Name:    "netcup CCP DNS API (DACH)",
			Region:  "DACH",
			Mode:    "native_api",
			Summary: "Direkte Anbindung an das netcup Customer Control Panel JSON-API.",
			PanelSteps: []string{
				"Im netcup Customer Control Panel unter Stammdaten -> API einen API-Key und ein API-Passwort erzeugen.",
				"Die Kundennummer steht oben rechts im CCP.",
			},
			Fields: []ProviderField{
				{Key: "customer_number", Label: "Kundennummer", Placeholder: "123456", Secret: false, Required: true},
				{Key: "api_key", Label: "API-Key", Placeholder: "...", Secret: false, Required: true},
				{Key: "api_password", Label: "API-Passwort", Placeholder: "...", Secret: true, Required: true},
				{Key: "zone_name", Label: "Domain / Zone", Placeholder: "firma.ch", Secret: false, Required: true},
			},
		},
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
			Code:    "powerdns",
			Name:    "PowerDNS / Infoblox REST API",
			Region:  "GLOBAL",
			Mode:    "native_api",
			Summary: "Für selbstbetriebene PowerDNS Authoritative Server oder Infoblox DDI Appliances.",
			PanelSteps: []string{
				"In der PowerDNS-Konfiguration api=yes und einen api-key setzen; die API läuft standardmässig auf Port 8081.",
				"Der Zonenname wird mit abschliessendem Punkt verwendet; AutoCert ergänzt ihn bei Bedarf.",
			},
			Fields: []ProviderField{
				{Key: "server_url", Label: "API Basis-URL", Placeholder: "https://ns1.firma.ch:8081", Secret: false, Required: true},
				{Key: "zone", Label: "Zone", Placeholder: "firma.ch", Secret: false, Required: true},
				{Key: "api_key", Label: "X-API-Key", Placeholder: "...", Secret: true, Required: true},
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
