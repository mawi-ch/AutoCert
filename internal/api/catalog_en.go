package api

import (
	"github.com/mawi-ch/AutoCert/internal/acmeclient"
)

// catalogEN translates the German texts of the target and DNS templates. The key is the German text;
// if an entry is missing, the text stays unchanged (product names, field names like "VDOM"). A test checks that
// every German-looking text is listed here.
var catalogEN = map[string]string{
	// --- Targets ---
	"NGINX Webserver / Reverse Proxy (SSH)": "NGINX web server / reverse proxy (SSH)",
	"Schreibt Zertifikat & Key atomar per SSH, prüft mit 'nginx -t' (inkl. Auto-Rollback bei Fehler) und lädt NGINX neu.": "Writes certificate & key atomically via SSH, checks with 'nginx -t' (with automatic rollback on error) and reloads NGINX.",
	"SSH Benutzer": "SSH user",
	"SSH Host-Key Fingerabdruck (SHA-256, optional)":                                                      "SSH host key fingerprint (SHA-256, optional)",
	"Empfohlen gegen MitM: Ausgabe von ssh-keyscan / ssh-keygen -lf. Leer lassen für Trust-On-First-Use.": "Recommended against MitM: output of ssh-keyscan / ssh-keygen -lf. Leave empty for Trust On First Use.",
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
	"Passwort":                         "Password",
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
	"Exchange Dienste (kommagetrennt)":                                                                             "Exchange services (comma-separated)",
	"Werte für Enable-ExchangeCertificate -Services, z. B. SMTP,IIS,IMAP,POP.":                                     "Values for Enable-ExchangeCertificate -Services, e.g. SMTP,IIS,IMAP,POP.",
	"Aktualisiert den Zertifikats-Thumbprint nahtlos in der NPS XML-Konfiguration und startet den IAS-Dienst neu.": "Updates the certificate thumbprint in the NPS XML configuration and restarts the IAS service.",
	"Bisheriger SHA-1 Thumbprint (für Policy-Ersetzung)":                                                           "Previous SHA-1 thumbprint (for policy replacement)",
	"Optional: alter Thumbprint ohne Leerzeichen":                                                                  "Optional: old thumbprint without spaces",
	"Bindet das Zertifikat auf RDSessionHost (RDP-tcp) sowie optional RDGateway, RDWebAccess & RDBroker.":          "Binds the certificate to RDSessionHost (RDP-tcp) and optionally RDGateway, RDWebAccess & RDBroker.",
	"Legt pro DNS-Name eine PFX-Datei (www.firma.ch.pfx, Wildcard _.firma.ch.pfx) in den Ordner des zentralen Zertifikatspeichers. IIS lädt sie selbst, Bindings bleiben unverändert.": "Places one PFX file per DNS name (www.company.com.pfx, wildcard _.company.com.pfx) into the folder of the Central Certificate Store. IIS loads them itself; bindings stay unchanged.",
	"CCS-Ordner (lokal oder UNC)": "CCS folder (local or UNC)",
	"Derselbe Ordner wie unter IIS > Zentralisierter Zertifikatspeicher. Das Agent-Dienstkonto braucht Schreibrecht (bei einer Freigabe: das Computerkonto).": "The same folder as under IIS > Centralized Certificates. The agent service account needs write access (for a share: the computer account).",
	"PFX-Passwort des Zertifikatspeichers": "PFX password of the certificate store",
	"Das in IIS hinterlegte Kennwort für private Schlüssel; alle PFX-Dateien im Speicher nutzen es.":         "The private key password configured in IIS; all PFX files in the store use it.",
	"Importiert in den Windows Machine Store und aktualisiert das HTTPS/SNI-Binding der gewählten IIS-Site.": "Imports into the Windows machine store and updates the HTTPS/SNI binding of the selected IIS site.",
	"Ersetztes Zertifikat entfernen":                   "Remove the replaced certificate",
	"Ersetztes Zertifikat entfernen (bei IIS)":         "Remove the replaced certificate (for IIS)",
	removeReplacedHint:                                 "After rebinding, deletes the previously deployed certificate and its key from LocalMachine\\My – only if AutoCert imported it and no HTTPS binding still uses it. Do not enable if the same certificate is also used on the server for RDP, Exchange or other services.",
	"Lokaler Linux-Dienst (NGINX / Postfix / HAProxy)": "Local Linux service (NGINX / Postfix / HAProxy)",
	"Schreibt Zertifikat & Key lokal über den Linux-Agenten ohne eingehenden SSH-Port und führt optional einen Reload-Befehl aus.": "Writes certificate & key locally through the Linux agent without an inbound SSH port and optionally runs a reload command.",
	"Lokaler Fullchain-Pfad":                            "Local full-chain path",
	"Lokaler Private-Key-Pfad":                          "Local private key path",
	"Kombiniertes PEM-Bundle (optional, z. B. HAProxy)": "Combined PEM bundle path (optional, e.g. HAProxy)",
	"Pre-Reload Testbefehl (optional)":                  "Pre-reload test command (optional)",
	"Wird vor Reload ausgeführt; bei Fehler erfolgt automatischer Rollback der Zertifikatsdateien.": "Executed before reload; rolls back the certificate files automatically on failure.",
	"RDS Rollen (kommagetrennt)": "RDS roles (comma-separated)",
	"Erlaubt: RDSessionHost, RDGateway, RDWebAccess, RDPublishing, RDRedirector.": "Allowed: RDSessionHost, RDGateway, RDWebAccess, RDPublishing, RDRedirector.",
	"Reload-Befehl (optional)": "Reload command (optional)",
	"Erlaubt sind systemctl reload/restart, service … reload, nginx -s reload und apachectl graceful; weitere gibt der Betreiber am Agent mit AUTOCERT_AGENT_ALLOWED_RELOAD frei. Leer lassen, wenn der Dienst die Dateien selbst neu liest.": "Allowed are systemctl reload/restart, service … reload, nginx -s reload and apachectl graceful; the operator allows more on the agent with AUTOCERT_AGENT_ALLOWED_RELOAD. Leave empty if the service rereads the files itself.",

	// --- DNS-Provider ---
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
	"RFC 2136 Dynamic DNS (BIND9 / Knot / PowerDNS mit TSIG)":                                                        "RFC 2136 dynamic DNS (BIND9 / Knot / PowerDNS with TSIG)",
	"Standardisiertes DNS-UPDATE-Protokoll (Port 53 + HMAC-SHA256 TSIG) für eigene Nameserver (Windows DNS unterstützt nur GSS-TSIG → dafür Agent nutzen).": "Standard DNS UPDATE protocol (port 53 + HMAC-SHA256 TSIG) for your own name servers (Windows DNS only supports GSS-TSIG → use the agent instead).",
	"TSIG Secret (Base64 oder Hex)":     "TSIG secret (Base64 or hex)",
	"Base64 aus tsig-keygen oder Hex …": "Base64 from tsig-keygen or hex …",
	"Akzeptiert direkt das Base64-Secret aus BIND tsig-keygen oder dessen Hex-Darstellung.": "Accepts the Base64 secret from BIND tsig-keygen directly or its hex representation.",
	"Autoritativer Nameserver (IP:Port)":                                                    "Authoritative name server (IP:port)",
	"Windows DNS über den AutoCert-Agent":                                                   "Windows DNS via the AutoCert agent",
	"Ein Windows-Agent im internen Netz setzt den TXT-Eintrag mit dem PowerShell-Modul DnsServer – ohne offenen Port 53 und ohne TSIG.":                                         "A Windows agent in the internal network sets the TXT record with the DnsServer PowerShell module – no open port 53 and no TSIG.",
	"Den Agent auf einem DNS-Server oder einem Server mit den RSAT-DNS-Tools installieren (Verteilung › Agenten).":                                                              "Install the agent on a DNS server or a server with the RSAT DNS tools (Deployment › Agents).",
	"Minimal-Rechte empfohlen: Auf der Zone bzw. nur auf _acme-challenge delegierte Schreibrechte für das Agent-Konto (DnsAdmins nur falls nötig, da weitreichende AD-Rechte).": "Least privilege recommended: delegate write rights on the zone or only on _acme-challenge to the agent account (DnsAdmins only if needed due to broad AD privileges).",
	"Agent-ID":                                      "Agent ID",
	"ID aus Verteilung › Agenten":                   "ID from Deployment › Agents",
	"DNS-Server (leer = lokal)":                     "DNS server (empty = local)",
	"Eigener Signierter Webhook (Custom Registrar)": "Own signed webhook (custom registrar)",
	"Ruft ein eigenes internes Skript / Gateway mit HMAC-SHA256-Signatur auf.":                                                                                                                 "Calls your own internal script / gateway with an HMAC-SHA256 signature.",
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
	"Auf dem Nameserver einen TSIG-Schlüssel anlegen (BIND: tsig-keygen -a hmac-sha256 autocert-tsig) und ihm nur 'update-policy' für _acme-challenge-Einträge der Zone erlauben.":             "Create a TSIG key on the name server (BIND: tsig-keygen -a hmac-sha256 autocert-tsig) and allow it only an 'update-policy' for _acme-challenge records of the zone.",
	"Das Geheimnis kann direkt als Base64 aus BIND (secret \"...\") oder als Hex-String (base64 -d | xxd -p -c 256) eingefügt werden.":                                                         "The secret can be pasted directly as Base64 from BIND (secret \"...\") or as a hex string (base64 -d | xxd -p -c 256).",
	"Der Webhook erhält per POST JSON mit fqdn und value und muss den TXT-Eintrag setzen bzw. wieder löschen.":                                                                                 "The webhook receives a POST with JSON fqdn and value and has to set or remove the TXT record.",
	"Mit HMAC-Secret signiert AutoCert jede Anfrage im Header X-AutoCert-Signature (sha256=<HMAC-SHA256 des Bodys als Hex>).":                                                                  "With an HMAC secret, AutoCert signs every request in the X-AutoCert-Signature header (sha256=<HMAC-SHA256 of the body as hex>).",
}

// templateCatalogs maps every additional language to its catalog (German is the source of the templates).
// A new language only needs another entry here.
var templateCatalogs = map[string]map[string]string{
	"en": catalogEN,
}

// templateTranslator returns the translation function for lang; ok is false if there is no catalog.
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

// localizeTargetTemplates returns the templates in the language of the request (German is the source).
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
			f.Label, f.Placeholder, f.Hint = tr(f.Label), tr(f.Placeholder), tr(f.Hint)
			fields[j] = f
		}
		ts[i].Fields = fields
	}
	return ts
}
