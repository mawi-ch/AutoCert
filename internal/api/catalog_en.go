package api

import (
	"github.com/mawi-ch/AutoCert/internal/acmeclient"
)

// catalogEN übersetzt die deutschen Texte der Zielsystem- und DNS-Vorlagen. Schlüssel ist der deutsche Text;
// fehlt ein Eintrag, bleibt der Text unverändert (Produktnamen, Feldnamen wie "VDOM"). Ein Test prüft, dass
// jeder deutsch aussehende Text hier steht.
var catalogEN = map[string]string{
	// --- Zielsysteme ---
	"Importiert Zertifikate per FortiOS API und bindet SSL-VPN, Admin-GUI und Firewall-VIPs unterbrechungsfrei um.": "Imports certificates via the FortiOS API and rebinds SSL VPN, admin GUI and firewall VIPs without interruption.",
	"Virtuelle Domain der FortiGate; ohne VDOM-Betrieb bleibt es bei „root“.":                                       "Virtual domain of the FortiGate; without VDOMs keep “root”.",
	"An SSL-VPN Portal binden":                       "Bind to SSL VPN portal",
	"An Admin-HTTPS GUI binden":                      "Bind to admin HTTPS GUI",
	"Selbstsigniertes Bootstrap-Zertifikat erlauben": "Allow self-signed bootstrap certificate",
	"Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft.": "Only for the initial setup while the device still shows its factory certificate. Turn it off afterwards – otherwise the peer is not verified.",
	"Installiert lokale Zertifikate auf FortiMail Mail-Gateways und setzt optional das Default-SMTP-Zertifikat.":                                     "Installs local certificates on FortiMail mail gateways and optionally sets the default SMTP certificate.",
	"Als Standard-SMTP/STARTTLS Zertifikat aktivieren":                              "Activate as default SMTP/STARTTLS certificate",
	"Automatisiert Zertifikate auf FortiPAM für Admin-GUI und ZTNA/PAM-Web-Portal.": "Automates certificates on FortiPAM for the admin GUI and the ZTNA/PAM web portal.",
	"An Admin-GUI binden":           "Bind to admin GUI",
	"An PAM/ZTNA Web-Portal binden": "Bind to PAM/ZTNA web portal",
	"Lädt Cert/Key nach /nsconfig/ssl, aktualisiert das bestehende sslcertkey-Objekt ohne Session-Abbruch und speichert die Config.": "Uploads cert/key to /nsconfig/ssl, updates the existing sslcertkey object without dropping sessions and saves the config.",
	"SSL CertKey Objektname": "SSL certKey object name",
	"Name des bestehenden certkey-Objekts (show ssl certKey). Es wird aktualisiert, nicht neu angelegt.": "Name of the existing certKey object (show ssl certKey). It is updated, not created.",
	"Running-Config persistent speichern (save ns config)":                                               "Save the running config (save ns config)",
	"NITRO Benutzername":                    "NITRO user name",
	"NITRO Passwort":                        "NITRO password",
	"NITRO API Passwort":                    "NITRO API password",
	"NGINX Webserver / Reverse Proxy (SSH)": "NGINX web server / reverse proxy (SSH)",
	"Schreibt Zertifikat & Key atomar per SSH, prüft mit 'nginx -t' (inkl. Auto-Rollback bei Fehler) und lädt NGINX neu.": "Writes certificate & key atomically via SSH, checks with 'nginx -t' (with automatic rollback on error) and reloads NGINX.",
	"SSH Benutzer":                 "SSH user",
	"Pfad für Fullchain-PEM":       "Path for full-chain PEM",
	"Pfad für Private-Key (0600)":  "Path for private key (0600)",
	"Pre-Reload Testbefehl":        "Pre-reload test command",
	"Reload-Befehl":                "Reload command",
	"Apache HTTPD Webserver (SSH)": "Apache HTTPD web server (SSH)",
	"Rollt Zertifikate per SSH auf Apache aus, führt apachectl configtest inkl. Rollback aus und lädt den Dienst neu.": "Deploys certificates to Apache via SSH, runs apachectl configtest with rollback and reloads the service.",
	"Azure Key Vault / Signierter Cloud-Webhook":                                                               "Azure Key Vault / signed cloud webhook",
	"Pusht Zertifikate an Azure Key Vault REST API 7.4 oder einen HMAC-SHA256-signierten Automations-Webhook.": "Pushes certificates to the Azure Key Vault REST API 7.4 or an HMAC-SHA256 signed automation webhook.",
	"Typ (azure_keyvault oder signed_webhook)":                                                                 "Type (azure_keyvault or signed_webhook)",
	"Ziel-URL":                         "Target URL",
	"HMAC-SHA256 Secret (für Webhook)": "HMAC-SHA256 secret (for webhook)",
	"Installiert das Zertifikat per Proxmox REST API (/certificates/custom) und startet pveproxy automatisch neu.": "Installs the certificate via the Proxmox REST API (/certificates/custom) and restarts pveproxy automatically.",
	"Node-Name": "Node name",
	"Name des Knotens wie in der Proxmox-Oberfläche links (Datacenter › Knoten).":                                     "Name of the node as shown on the left in the Proxmox UI (Datacenter › node).",
	"Datacenter › Permissions › API Tokens. Der Token braucht Sys.Modify auf dem Knoten.":                             "Datacenter › Permissions › API Tokens. The token needs Sys.Modify on the node.",
	"Aktualisiert das TLS-Zertifikat auf Proxmox Backup Server (Port 8007) per API-Token.":                            "Updates the TLS certificate on Proxmox Backup Server (port 8007) using an API token.",
	"Ersetzt das Machine-SSL-Zertifikat über die vSphere REST API (/api/vcenter/certificate-management/vcenter/tls).": "Replaces the machine SSL certificate via the vSphere REST API (/api/vcenter/certificate-management/vcenter/tls).",
	"vSphere Admin Benutzer": "vSphere admin user",
	"Passwort":               "Password",
	"Aktualisiert das Host-Zertifikat auf Standalone-ESXi-Hosts (unterstützt auch Site-Relay im Management-VLAN).": "Updates the host certificate on standalone ESXi hosts (also via site relay in the management VLAN).",
	"ESXi Benutzer": "ESXi user",
	"Importiert Zertifikat & Private Key über die PAN-OS XML API und führt optional einen Commit aus.": "Imports certificate & private key via the PAN-OS XML API and optionally commits.",
	"Zertifikatsname auf PAN-OS":          "Certificate name on PAN-OS",
	"Konfiguration automatisch committen": "Commit the configuration automatically",
	"Aktualisiert Zertifikate auf Kemp LoadMaster unterbrechungsfrei über /access/addcert.": "Updates certificates on Kemp LoadMaster without interruption via /access/addcert.",
	"Zertifikatsname":    "Certificate name",
	"Benutzername (bal)": "User name (bal)",
	"Lädt PEM-Zertifikate per Sophos XML API auf XGS/XG Firewalls hoch.": "Uploads PEM certificates to XGS/XG firewalls via the Sophos XML API.",
	"Zertifikatsname in Sophos": "Certificate name in Sophos",
	"API-Admin Benutzer":        "API admin user",
	"Importiert Zertifikate direkt über die Synology DSM WebAPI (alternativ zum ACME-Pull auf :8444).": "Imports certificates directly via the Synology DSM WebAPI (alternative to ACME pull on :8444).",
	"Zertifikats-Beschreibung":       "Certificate description",
	"Als Standard-Zertifikat setzen": "Set as default certificate",
	"DSM Admin Benutzer":             "DSM admin user",
	"Installiert Zertifikat & Key über die F5 iControl REST API (/mgmt/tm/sys/crypto).": "Installs certificate & key via the F5 iControl REST API (/mgmt/tm/sys/crypto).",
	"Crypto-Objektname": "Crypto object name",
	"REST Benutzer":     "REST user",
	"Schreibt das kombinierte Fullchain+Key PEM-Bundle per SSH, prüft mit haproxy -c und lädt neu.": "Writes the combined full-chain+key PEM bundle via SSH, checks with haproxy -c and reloads.",
	"Ziel-PEM-Pfad":                         "Target PEM path",
	"Configtest-Befehl":                     "Config test command",
	"Windows Server per WinRM (ohne Agent)": "Windows Server via WinRM (no agent)",
	"Installiert das Zertifikat ohne Agent über WinRM (HTTPS, Port 5986) und bindet es optional an IIS oder RDP. Auf dem Server einmalig: winrm quickconfig -transport:https.": "Installs the certificate without an agent via WinRM (HTTPS, port 5986) and optionally binds it to IIS or RDP. Once on the server: winrm quickconfig -transport:https.",
	"Windows-Server (FQDN oder IP)":                           "Windows server (FQDN or IP)",
	"WinRM-Port (HTTPS)":                                      "WinRM port (HTTPS)",
	"Fingerabdruck des WinRM-Zertifikats (SHA-256, optional)": "Fingerprint of the WinRM certificate (SHA-256, optional)",
	"Nur nötig, wenn das WinRM-Zertifikat selbstsigniert ist. Auf dem Server: certutil -store My <Thumbprint> zeigt „Zertifikathash(sha256)“.": "Only needed if the WinRM certificate is self-signed. On the server: certutil -store My <thumbprint> shows “Cert Hash(sha256)”.",
	"Verwendung":                                 "Use",
	"IIS-Website (HTTPS-Bindung)":                "IIS website (HTTPS binding)",
	"Remotedesktop (RDP)":                        "Remote Desktop (RDP)",
	"Nur in den Zertifikatsspeicher importieren": "Only import into the certificate store",
	"IIS-Site (bei IIS)":                         "IIS site (for IIS)",
	"Host-Header (SNI, optional)":                "Host header (SNI, optional)",
	"HTTPS-Port der Website":                     "HTTPS port of the website",
	"Benutzer":                                   "User",
	"Domänenkonto (FIRMA\\benutzer oder benutzer@firma.ch) oder lokales Konto mit Administratorrechten auf dem Server. Anmeldung per NTLM über HTTPS.": "Domain account (COMPANY\\user or user@company.com) or local account with administrator rights on the server. Sign-in via NTLM over HTTPS.",
	"Läuft lokal via autocert-agent auf dem DC: Importiert in LocalMachine/NTDS und triggert RootDSE renewServerCertificate ohne Reboot.":              "Runs locally via autocert-agent on the DC: imports into LocalMachine/NTDS and triggers RootDSE renewServerCertificate without a reboot.",
	"In LocalMachine\\My & NTDS Zertifikatspeicher importieren":                                                                                        "Import into the LocalMachine\\My & NTDS certificate stores",
	"Läuft lokal via autocert-agent auf Exchange und aktiviert das Zertifikat via Enable-ExchangeCertificate für alle Maildienste.":                    "Runs locally via autocert-agent on Exchange and activates the certificate with Enable-ExchangeCertificate for all mail services.",
	"Exchange Dienste (kommagetrennt)":                                                                                             "Exchange services (comma-separated)",
	"Werte für Enable-ExchangeCertificate -Services, z. B. SMTP,IIS,IMAP,POP.":                                                     "Values for Enable-ExchangeCertificate -Services, e.g. SMTP,IIS,IMAP,POP.",
	"Aktualisiert den Zertifikats-Thumbprint nahtlos in der NPS XML-Konfiguration und startet den IAS-Dienst neu.":                 "Updates the certificate thumbprint in the NPS XML configuration and restarts the IAS service.",
	"Bisheriger SHA-1 Thumbprint (für Policy-Ersetzung)":                                                                           "Previous SHA-1 thumbprint (for policy replacement)",
	"Optional: alter Thumbprint ohne Leerzeichen":                                                                                  "Optional: old thumbprint without spaces",
	"Bindet das Zertifikat auf RDSessionHost (RDP-tcp) sowie optional RDGateway, RDWebAccess & RDBroker.":                          "Binds the certificate to RDSessionHost (RDP-tcp) and optionally RDGateway, RDWebAccess & RDBroker.",
	"Importiert in den Windows Machine Store und aktualisiert das HTTPS/SNI-Binding der gewählten IIS-Site.":                       "Imports into the Windows machine store and updates the HTTPS/SNI binding of the selected IIS site.",
	"Lokaler Linux-Dienst (NGINX / Postfix / HAProxy)":                                                                             "Local Linux service (NGINX / Postfix / HAProxy)",
	"Schreibt Zertifikat & Key lokal über den Linux-Agenten ohne eingehenden SSH-Port und führt optional einen Reload-Befehl aus.": "Writes certificate & key locally through the Linux agent without an inbound SSH port and optionally runs a reload command.",
	"Lokaler Fullchain-Pfad":   "Local full-chain path",
	"Lokaler Private-Key-Pfad": "Local private key path",
	"Reload-Befehl (optional)": "Reload command (optional)",
	"Erlaubt sind systemctl reload/restart, service … reload, nginx -s reload und apachectl graceful; weitere gibt der Betreiber am Agent mit AUTOCERT_AGENT_ALLOWED_RELOAD frei. Leer lassen, wenn der Dienst die Dateien selbst neu liest.": "Allowed are systemctl reload/restart, service … reload, nginx -s reload and apachectl graceful; the operator allows more on the agent with AUTOCERT_AGENT_ALLOWED_RELOAD. Leave empty if the service rereads the files itself.",

	// --- DNS-Provider ---
	"Direkte REST-API v2 (Genf/Winterthur) – ideal für Hauptzonen oder als isolierte Schweizer CNAME-Challenge-Zone.": "Direct REST API v2 (Geneva/Winterthur) – ideal for main zones or as an isolated Swiss CNAME challenge zone.",
	"Zonen-Name (Domain)":                     "Zone name (domain)",
	"Exoscale Cloud DNS (CH – Zürich / Genf)": "Exoscale Cloud DNS (CH – Zurich / Geneva)",
	"Direkte Schweizer Cloud-DNS-API v2 (Zonen ch-dk-2 Zürich & ch-gva-2 Genf) mit EXO2-HMAC-SHA256 Signierung.": "Direct Swiss cloud DNS API v2 (zones ch-dk-2 Zurich & ch-gva-2 Geneva) with EXO2-HMAC-SHA256 signing.",
	"Hostpoint (CH – via CNAME-Delegation)": "Hostpoint (CH – via CNAME delegation)",
	"Empfohlener Sicherheitsstandard für Hostpoint-Domains: Einmaliger CNAME im Hostpoint Control Panel auf deine API-Challenge-Zone.": "Recommended for Hostpoint domains: a one-time CNAME in the Hostpoint control panel pointing to your API challenge zone.",
	"cyon (CH – my.cyon.ch via CNAME-Delegation)":                                                                    "cyon (CH – my.cyon.ch via CNAME delegation)",
	"Sichere Anbindung von cyon-Kundendomains ohne Herausgabe des my.cyon.ch Hauptlogins.":                           "Connects cyon customer domains without handing out the my.cyon.ch main login.",
	"Metanet (CH – via CNAME-Delegation)":                                                                            "Metanet (CH – via CNAME delegation)",
	"Einmalige CNAME-Hinterlegung in der Metanet DNS-Verwaltung für vollautomatische Wildcard- & Einzelzertifikate.": "A one-time CNAME in the Metanet DNS management for fully automatic wildcard & single certificates.",
	"Hoststar (CH – MyPanel via CNAME-Delegation)":                                                                   "Hoststar (CH – MyPanel via CNAME delegation)",
	"Einmaliger CNAME im Hoststar MyPanel -> Domain -> DNS-Einstellungen.":                                           "A one-time CNAME in Hoststar MyPanel -> Domain -> DNS settings.",
	"Swisscom / SWITCH (CH – via CNAME-Delegation)":                                                                  "Swisscom / SWITCH (CH – via CNAME delegation)",
	"Für Swisscom HomepageTool / Enterprise DNS verwaltete Zonen ohne direkte ACME-API.":                             "For zones managed in Swisscom HomepageTool / Enterprise DNS without a direct ACME API.",
	"Weltweit schnellste Anycast-Propagation – ideal sowohl direkt als auch als kostenlose CNAME-Challenge-Zone.":    "Very fast anycast propagation – ideal directly and as a free CNAME challenge zone.",
	"Cloudflare Zone ID (32 Zeichen)":                                                                                "Cloudflare zone ID (32 characters)",
	"Direkte Anbindung an Azure Public DNS Zones per Managed Identity / Service Principal Token.":                    "Direct connection to Azure public DNS zones with a managed identity / service principal token.",
	"Direkte Hetzner DNS REST-API für Domains und dedizierte Challenge-Subzonen.":                                    "Direct Hetzner DNS REST API for domains and dedicated challenge subzones.",
	"Zonen-Name": "Zone name",
	"Offizielle IONOS Developer DNS API v1 (X-API-Key: prefix.secret).": "Official IONOS Developer DNS API v1 (X-API-Key: prefix.secret).",
	"Direkte Anbindung an das netcup Customer Control Panel JSON-API.":  "Direct connection to the netcup Customer Control Panel JSON API.",
	"Kundennummer": "Customer number",
	"API-Passwort": "API password",
	"RFC 2136 Dynamic DNS (BIND9 / Windows DNS mit TSIG)":                                       "RFC 2136 dynamic DNS (BIND9 / Windows DNS with TSIG)",
	"Standardisiertes DNS-UPDATE-Protokoll (Port 53 + HMAC-SHA256 TSIG) für eigene Nameserver.": "Standard DNS UPDATE protocol (port 53 + HMAC-SHA256 TSIG) for your own name servers.",
	"Autoritativer Nameserver (IP:Port)":                                                        "Authoritative name server (IP:port)",
	"Für selbstbetriebene PowerDNS Authoritative Server oder Infoblox DDI Appliances.":          "For self-hosted PowerDNS authoritative servers or Infoblox DDI appliances.",
	"API Basis-URL": "API base URL",
	"Eigener Signierter Webhook (Custom Registrar)":                                                                                                                                            "Own signed webhook (custom registrar)",
	"Ruft ein eigenes internes Skript / Gateway mit HMAC-SHA256-Signatur auf.":                                                                                                                 "Calls your own internal script / gateway with an HMAC-SHA256 signature.",
	"Im Infomaniak Manager unter Konto -> API-Token ein neues Token mit Berechtigung 'domain' (dns:read / dns:write) erstellen.":                                                               "In the Infomaniak Manager under Account -> API tokens, create a new token with the 'domain' scope (dns:read / dns:write).",
	"Domainname der verwalteten Zone (z. B. firma.ch oder acme-auth.firma.ch) unten eintragen.":                                                                                                "Enter the domain name of the managed zone below (e.g. company.com or acme-auth.company.com).",
	"Im Exoscale Portal unter IAM -> API Keys einen eingeschränkten Key nur für den Dienst 'dns' erstellen.":                                                                                   "In the Exoscale portal under IAM -> API keys, create a restricted key for the 'dns' service only.",
	"Die UUID der DNS-Domain aus dem Exoscale Portal kopieren und unten einfügen.":                                                                                                             "Copy the UUID of the DNS domain from the Exoscale portal and paste it below.",
	"Im Hostpoint Control Panel -> Domains -> [Deine Domain] -> DNS-Zone bearbeiten öffnen.":                                                                                                   "Open Hostpoint Control Panel -> Domains -> [your domain] -> Edit DNS zone.",
	"Neuen Eintrag hinzufügen: Typ = CNAME, Hostname = _acme-challenge, Ziel = siehe berechneten CNAME-Zielwert unten.":                                                                        "Add a new record: type = CNAME, host name = _acme-challenge, target = the computed CNAME target below.",
	"Die eigentliche TXT-Ausstellung erfolgt vollautomatisch über einen deiner API-Provider (z. B. Infomaniak, Cloudflare oder Exoscale) mit gesetztem Feld 'Isolierte CNAME-Challenge-Zone'.": "The TXT records themselves are set automatically by one of your API providers (e.g. Infomaniak, Cloudflare or Exoscale) with the field 'Isolated CNAME challenge zone' set.",
	"In my.cyon.ch anmelden -> Webhosting -> DNS-Editor -> Domain auswählen.":                                                                                                                  "Sign in to my.cyon.ch -> Web hosting -> DNS editor -> select the domain.",
	"CNAME-Record anlegen: Name = _acme-challenge, TTL = 600, Ziel = berechnetes Challenge-Ziel unten (mit abschliessendem Punkt falls gefordert).":                                            "Create a CNAME record: name = _acme-challenge, TTL = 600, target = the computed challenge target below (with a trailing dot if required).",
	"Danach mit dem Live-Prüfbutton unten kontrollieren, ob der CNAME aktiv aufgelöst wird.":                                                                                                   "Then use the live check button below to confirm the CNAME resolves.",
	"Im Metanet Control Panel die DNS-Einstellungen der Kundendomain öffnen.":                                                                                                                  "Open the DNS settings of the customer domain in the Metanet control panel.",
	"Neuen CNAME-Eintrag erfassen: Subdomain = _acme-challenge, Ziel = berechneter Delegations-FQDN unten.":                                                                                    "Add a new CNAME record: subdomain = _acme-challenge, target = the computed delegation FQDN below.",
	"Im Hoststar MyPanel -> Domain -> DNS-Einstellungen der gewünschten Domain öffnen.":                                                                                                        "Open Hoststar MyPanel -> Domain -> DNS settings of the domain.",
	"Eintrag hinzufügen: Host = _acme-challenge, Typ = CNAME, Wert = berechneter Delegations-FQDN unten.":                                                                                      "Add a record: host = _acme-challenge, type = CNAME, value = the computed delegation FQDN below.",
	"Im Swisscom Kundencenter / Enterprise DNS Portal den DNS-Eintrag für die Domain bearbeiten.":                                                                                              "Edit the DNS record of the domain in the Swisscom customer center / Enterprise DNS portal.",
	"CNAME anlegen: _acme-challenge -> berechneter Delegations-FQDN deiner Challenge-Zone.":                                                                                                    "Create the CNAME: _acme-challenge -> the computed delegation FQDN of your challenge zone.",
	"Im Cloudflare-Dashboard unter Mein Profil -> API-Token ein Token mit der Vorlage 'Zone-DNS bearbeiten' erstellen und auf die eine Zone beschränken.":                                      "In the Cloudflare dashboard under My Profile -> API Tokens, create a token from the 'Edit zone DNS' template and limit it to the one zone.",
	"Die Zonen-ID steht in der Übersicht der Domain rechts unter 'API'.":                                                                                                                       "The zone ID is on the domain's overview page on the right under 'API'.",
	"Einen Service Principal (App-Registrierung) anlegen und ihm auf der DNS-Zone nur die Rolle 'DNS Zone Contributor' geben.":                                                                 "Create a service principal (app registration) and give it only the 'DNS Zone Contributor' role on the DNS zone.",
	"Ein Zugriffstoken für https://management.azure.com/ beziehen (z. B. az account get-access-token) – es läuft nach etwa einer Stunde ab und muss erneuert werden.":                          "Get an access token for https://management.azure.com/ (e.g. az account get-access-token) – it expires after about an hour and must be renewed.",
	"In der Hetzner DNS Console unter API-Token ein neues Token erstellen.":                                                                                                                    "Create a new token under API tokens in the Hetzner DNS Console.",
	"Die Zonen-ID steht in der Adresszeile der Zone (dns.hetzner.com/zone/<ID>).":                                                                                                              "The zone ID is in the zone's address bar (dns.hetzner.com/zone/<ID>).",
	"Im IONOS Developer-Portal einen API-Key erstellen; er besteht aus Präfix und Geheimnis (präfix.geheimnis).":                                                                               "Create an API key in the IONOS developer portal; it consists of prefix and secret (prefix.secret).",
	"Die Zonen-UUID über GET https://api.hosting.ionos.com/dns/v1/zones ermitteln.":                                                                                                            "Look up the zone UUID with GET https://api.hosting.ionos.com/dns/v1/zones.",
	"Im netcup Customer Control Panel unter Stammdaten -> API einen API-Key und ein API-Passwort erzeugen.":                                                                                    "In the netcup Customer Control Panel under Master Data -> API, create an API key and an API password.",
	"Die Kundennummer steht oben rechts im CCP.":                                                                                                                                               "The customer number is at the top right of the CCP.",
	"Auf dem Nameserver einen TSIG-Schlüssel anlegen (BIND: tsig-keygen -a hmac-sha256 autocert-tsig) und ihm nur 'update-policy' für _acme-challenge-Einträge der Zone erlauben.":             "Create a TSIG key on the name server (BIND: tsig-keygen -a hmac-sha256 autocert-tsig) and allow it only an 'update-policy' for _acme-challenge records of the zone.",
	"Das Geheimnis wird hier als Hex erwartet: base64 -d | xxd -p wandelt den BIND-Wert um.":                                                                                                   "The secret is expected as hex here: base64 -d | xxd -p converts the BIND value.",
	"In der PowerDNS-Konfiguration api=yes und einen api-key setzen; die API läuft standardmässig auf Port 8081.":                                                                              "Set api=yes and an api-key in the PowerDNS configuration; the API listens on port 8081 by default.",
	"Der Zonenname wird mit abschliessendem Punkt verwendet; AutoCert ergänzt ihn bei Bedarf.":                                                                                                 "The zone name is used with a trailing dot; AutoCert adds it if missing.",
	"Der Webhook erhält per POST JSON mit fqdn und value und muss den TXT-Eintrag setzen bzw. wieder löschen.":                                                                                 "The webhook receives a POST with JSON fqdn and value and has to set or remove the TXT record.",
	"Mit HMAC-Secret signiert AutoCert jede Anfrage im Header X-AutoCert-Signature (sha256=<HMAC-SHA256 des Bodys als Hex>).":                                                                  "With an HMAC secret, AutoCert signs every request in the X-AutoCert-Signature header (sha256=<HMAC-SHA256 of the body as hex>).",
}

// templateCatalogs ordnet jeder weiteren Sprache ihren Katalog zu (Deutsch ist die Quelle der Vorlagen).
// Eine neue Sprache braucht nur einen weiteren Eintrag hier.
var templateCatalogs = map[string]map[string]string{
	"en": catalogEN,
}

// templateTranslator liefert die Übersetzungsfunktion für lang; ok ist false, wenn es keinen Katalog gibt.
func templateTranslator(lang string) (tr func(string) string, ok bool) {
	cat, ok := templateCatalogs[lang]
	if !ok {
		return nil, false
	}
	return func(s string) string {
		if v, found := cat[s]; found {
			return v
		}
		return s
	}, true
}

func localizeFields(fs []targetFieldSpec, tr func(string) string) []targetFieldSpec {
	out := make([]targetFieldSpec, len(fs))
	for i, f := range fs {
		f.Label, f.Hint, f.Placeholder = tr(f.Label), tr(f.Hint), tr(f.Placeholder)
		if len(f.Options) > 0 {
			opts := make([]targetFieldOption, len(f.Options))
			for j, o := range f.Options {
				opts[j] = targetFieldOption{Value: o.Value, Label: tr(o.Label)}
			}
			f.Options = opts
		}
		out[i] = f
	}
	return out
}

// localizeTargetTemplates liefert die Vorlagen in der Sprache der Anfrage (Deutsch ist die Quelle).
func localizeTargetTemplates(ts []targetTemplate, lang string) []targetTemplate {
	tr, ok := templateTranslator(lang)
	if !ok {
		return ts
	}
	for i := range ts {
		ts[i].Name, ts[i].Description = tr(ts[i].Name), tr(ts[i].Description)
		ts[i].ConfigFields = localizeFields(ts[i].ConfigFields, tr)
		ts[i].CredentialFields = localizeFields(ts[i].CredentialFields, tr)
	}
	return ts
}

func localizeProviderTemplates(ts []acmeclient.ProviderTemplate, lang string) []acmeclient.ProviderTemplate {
	tr, ok := templateTranslator(lang)
	if !ok {
		return ts
	}
	for i := range ts {
		ts[i].Name, ts[i].Summary = tr(ts[i].Name), tr(ts[i].Summary)
		steps := make([]string, len(ts[i].PanelSteps))
		for j, s := range ts[i].PanelSteps {
			steps[j] = tr(s)
		}
		ts[i].PanelSteps = steps
		fields := make([]acmeclient.ProviderField, len(ts[i].Fields))
		for j, f := range ts[i].Fields {
			f.Label, f.Placeholder = tr(f.Label), tr(f.Placeholder)
			fields[j] = f
		}
		ts[i].Fields = fields
	}
	return ts
}
