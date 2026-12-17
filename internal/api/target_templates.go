package api

import (
	"net/http"

	"github.com/mawi-ch/AutoCert/internal/auth"
	"github.com/mawi-ch/AutoCert/internal/i18n"
)

type targetFieldSpec struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	InputType   string `json:"input_type"` // text, password, number, checkbox, textarea, select
	Required    bool   `json:"required"`
	DefaultVal  any    `json:"default_val,omitempty"`
	Placeholder string `json:"placeholder,omitempty"`
	Hint        string `json:"hint,omitempty"`
	// Options only applies to input_type "select".
	Options []targetFieldOption `json:"options,omitempty"`
}

type targetFieldOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type targetTemplate struct {
	Type              string            `json:"type"`
	Name              string            `json:"name"`
	Category          string            `json:"category"`        // appliance, webserver_cloud, agent_local
	Group             string            `json:"group,omitempty"` // module category (firewall, hypervisor …)
	DefaultMode       string            `json:"default_mode"`    // direct, site_relay, agent_local
	SupportsSiteRelay bool              `json:"supports_site_relay"`
	Description       string            `json:"description"`
	ConfigFields      []targetFieldSpec `json:"config_fields"`
	CredentialFields  []targetFieldSpec `json:"credential_fields"`
}

const removeReplacedHint = "Löscht nach dem Umbinden das zuvor ausgerollte Zertifikat samt Schlüssel aus LocalMachine\\My – nur wenn AutoCert es importiert hat und kein HTTPS-Binding es mehr nutzt. Nicht aktivieren, wenn dasselbe Zertifikat auf dem Server auch für RDP, Exchange oder andere Dienste verwendet wird."

func buildTargetTemplates() []targetTemplate {
	return []targetTemplate{
		{
			Type:              "ssh_nginx",
			Name:              "NGINX Webserver / Reverse Proxy (SSH)",
			Category:          "webserver_cloud",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Schreibt Zertifikat & Key atomar per SSH, prüft mit 'nginx -t' (inkl. Auto-Rollback bei Fehler) und lädt NGINX neu.",
			ConfigFields: []targetFieldSpec{
				{Key: "host", Label: "SSH Hostname / IP", InputType: "text", Required: true, Placeholder: "web01.intern.lan"},
				{Key: "port", Label: "SSH Port", InputType: "number", DefaultVal: 22, Placeholder: "22"},
				{Key: "user", Label: "SSH Benutzer", InputType: "text", DefaultVal: "autocert", Placeholder: "autocert"},
				{Key: "host_key_fingerprint", Label: "SSH Host-Key Fingerabdruck (SHA-256, optional)", InputType: "text", Placeholder: "SHA256:...",
					Hint: "Empfohlen gegen MitM: Ausgabe von ssh-keyscan / ssh-keygen -lf. Leer lassen für Trust-On-First-Use."},
				{Key: "fullchain_path", Label: "Pfad für Fullchain-PEM", InputType: "text", Required: true, DefaultVal: "/etc/nginx/ssl/app.fullchain.pem"},
				{Key: "privkey_path", Label: "Pfad für Private-Key (0600)", InputType: "text", Required: true, DefaultVal: "/etc/nginx/ssl/app.key"},
				{Key: "test_command", Label: "Pre-Reload Testbefehl", InputType: "text", DefaultVal: "sudo nginx -t"},
				{Key: "reload_command", Label: "Reload-Befehl", InputType: "text", DefaultVal: "sudo systemctl reload nginx"},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "private_key_pem", Label: "SSH Private Key (PEM / OpenSSH)", InputType: "textarea", Required: true, Placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----"},
			},
		},
		{
			Type:              "ssh_apache",
			Name:              "Apache HTTPD Webserver (SSH)",
			Category:          "webserver_cloud",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Rollt Zertifikate per SSH auf Apache aus, führt apachectl configtest inkl. Rollback aus und lädt den Dienst neu.",
			ConfigFields: []targetFieldSpec{
				{Key: "host", Label: "SSH Hostname / IP", InputType: "text", Required: true, Placeholder: "apache01.intern.lan"},
				{Key: "port", Label: "SSH Port", InputType: "number", DefaultVal: 22},
				{Key: "user", Label: "SSH Benutzer", InputType: "text", DefaultVal: "autocert"},
				{Key: "host_key_fingerprint", Label: "SSH Host-Key Fingerabdruck (SHA-256, optional)", InputType: "text", Placeholder: "SHA256:...",
					Hint: "Empfohlen gegen MitM: Ausgabe von ssh-keyscan / ssh-keygen -lf. Leer lassen für Trust-On-First-Use."},
				{Key: "fullchain_path", Label: "Pfad für Fullchain-PEM", InputType: "text", Required: true, DefaultVal: "/etc/ssl/certs/app.fullchain.pem"},
				{Key: "privkey_path", Label: "Pfad für Private-Key (0600)", InputType: "text", Required: true, DefaultVal: "/etc/ssl/private/app.key"},
				{Key: "test_command", Label: "Pre-Reload Testbefehl", InputType: "text", DefaultVal: "sudo apachectl configtest"},
				{Key: "reload_command", Label: "Reload-Befehl", InputType: "text", DefaultVal: "sudo systemctl reload apache2 || sudo systemctl reload httpd"},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "private_key_pem", Label: "SSH Private Key (PEM / OpenSSH)", InputType: "textarea", Required: true, Placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----"},
			},
		},
		{
			Type:              "cloud_webhook",
			Name:              "Azure Key Vault / Signierter Cloud-Webhook",
			Category:          "webserver_cloud",
			DefaultMode:       "direct",
			SupportsSiteRelay: false,
			Description:       "Pusht Zertifikate an Azure Key Vault REST API 7.4 oder einen HMAC-SHA256-signierten Automations-Webhook.",
			ConfigFields: []targetFieldSpec{
				{Key: "provider", Label: "Typ (azure_keyvault oder signed_webhook)", InputType: "text", Required: true, DefaultVal: "signed_webhook"},
				{Key: "url", Label: "Ziel-URL", InputType: "text", Required: true, Placeholder: "https://myvault.vault.azure.net/certificates/..."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "bearer_token", Label: "Bearer Token (optional)", InputType: "password"},
				{Key: "hmac_secret", Label: "HMAC-SHA256 Secret (für Webhook)", InputType: "password"},
			},
		},
		{
			Type:              "haproxy",
			Name:              "HAProxy Loadbalancer (SSH PEM-Bundle)",
			Category:          "webserver_cloud",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Schreibt das kombinierte Fullchain+Key PEM-Bundle per SSH, prüft mit haproxy -c und lädt neu.",
			ConfigFields: []targetFieldSpec{
				{Key: "host", Label: "SSH Hostname / IP", InputType: "text", Required: true, Placeholder: "lb01.example.com"},
				{Key: "port", Label: "SSH Port", InputType: "number", DefaultVal: 22},
				{Key: "user", Label: "SSH Benutzer", InputType: "text", DefaultVal: "autocert"},
				{Key: "host_key_fingerprint", Label: "SSH Host-Key Fingerabdruck (SHA-256, optional)", InputType: "text", Placeholder: "SHA256:...",
					Hint: "Empfohlen gegen MitM: Ausgabe von ssh-keyscan / ssh-keygen -lf. Leer lassen für Trust-On-First-Use."},
				{Key: "bundle_path", Label: "Ziel-PEM-Pfad", InputType: "text", Required: true, DefaultVal: "/etc/haproxy/certs/autocert.pem"},
				{Key: "test_command", Label: "Configtest-Befehl", InputType: "text", DefaultVal: "sudo haproxy -c -f /etc/haproxy/haproxy.cfg"},
				{Key: "reload_command", Label: "Reload-Befehl", InputType: "text", DefaultVal: "sudo systemctl reload haproxy"},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "private_key_pem", Label: "SSH Private Key (PEM / OpenSSH)", InputType: "textarea", Required: true},
			},
		},
		{
			Type:              "winrm",
			Name:              "Windows Server per WinRM (ohne Agent)",
			Category:          "agent_local",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Installiert das Zertifikat ohne Agent über WinRM (HTTPS, Port 5986) und bindet es optional an IIS oder RDP. Auf dem Server einmalig: winrm quickconfig -transport:https.",
			ConfigFields: []targetFieldSpec{
				{Key: "host", Label: "Windows-Server (FQDN oder IP)", InputType: "text", Required: true, Placeholder: "iis01.firma.intern"},
				{Key: "port", Label: "WinRM-Port (HTTPS)", InputType: "number", DefaultVal: 5986},
				{Key: "cert_sha256", Label: "Fingerabdruck des WinRM-Zertifikats (SHA-256, optional)", InputType: "text", Placeholder: "z. B. 3F9A…",
					Hint: "Nur nötig, wenn das WinRM-Zertifikat selbstsigniert ist. Auf dem Server: certutil -store My <Thumbprint> zeigt „Zertifikathash(sha256)“."},
				{Key: "role", Label: "Verwendung", InputType: "select", DefaultVal: "iis", Options: []targetFieldOption{
					{Value: "iis", Label: "IIS-Website (HTTPS-Bindung)"},
					{Value: "rdp", Label: "Remotedesktop (RDP)"},
					{Value: "store", Label: "Nur in den Zertifikatsspeicher importieren"},
				}},
				{Key: "iis_site", Label: "IIS-Site (bei IIS)", InputType: "text", DefaultVal: "Default Web Site"},
				{Key: "host_header", Label: "Host-Header (SNI, optional)", InputType: "text", Placeholder: "app.firma.intern"},
				{Key: "iis_port", Label: "HTTPS-Port der Website", InputType: "number", DefaultVal: 443},
				{Key: "remove_replaced", Label: "Ersetztes Zertifikat entfernen (bei IIS)", InputType: "checkbox", DefaultVal: false, Hint: removeReplacedHint},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "Benutzer", InputType: "text", Required: true, Placeholder: "FIRMA\\svc-autocert",
					Hint: "Domänenkonto (FIRMA\\benutzer oder benutzer@firma.ch) oder lokales Konto mit Administratorrechten auf dem Server. Anmeldung per NTLM über HTTPS."},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "agent_windows_dc",
			Name:              "Windows Domain Controller (LDAPS + KDC)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Läuft lokal via autocert-agent auf dem DC: Importiert in LocalMachine/NTDS und triggert RootDSE renewServerCertificate ohne Reboot.",
			ConfigFields: []targetFieldSpec{
				{Key: "enable_ntds_store", Label: "In LocalMachine\\My & NTDS Zertifikatspeicher importieren", InputType: "checkbox", DefaultVal: true},
			},
			CredentialFields: []targetFieldSpec{},
		},
		{
			Type:              "agent_exchange",
			Name:              "Microsoft Exchange Server (SMTP / IIS / IMAP)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Läuft lokal via autocert-agent auf Exchange und aktiviert das Zertifikat via Enable-ExchangeCertificate für alle Maildienste.",
			ConfigFields: []targetFieldSpec{
				{Key: "services", Label: "Exchange Dienste (kommagetrennt)", InputType: "text", Required: true, DefaultVal: "SMTP,IIS,IMAP", Hint: "Werte für Enable-ExchangeCertificate -Services, z. B. SMTP,IIS,IMAP,POP."},
			},
			CredentialFields: []targetFieldSpec{},
		},
		{
			Type:              "agent_windows_nps",
			Name:              "Windows NPS / RADIUS (802.1X EAP-TLS & PEAP)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Aktualisiert den Zertifikats-Thumbprint nahtlos in der NPS XML-Konfiguration und startet den IAS-Dienst neu.",
			ConfigFields: []targetFieldSpec{
				{Key: "previous_thumbprint", Label: "Bisheriger SHA-1 Thumbprint (für Policy-Ersetzung)", InputType: "text", Placeholder: "Optional: alter Thumbprint ohne Leerzeichen"},
			},
			CredentialFields: []targetFieldSpec{},
		},
		{
			Type:              "agent_windows_rds",
			Name:              "Microsoft RDS / Terminalserver (3389 & Gateway)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Bindet das Zertifikat auf RDSessionHost (RDP-tcp) sowie optional RDGateway, RDWebAccess & RDBroker.",
			ConfigFields: []targetFieldSpec{
				{Key: "roles", Label: "RDS Rollen (kommagetrennt)", InputType: "text", DefaultVal: "RDSessionHost",
					Hint: "Erlaubt: RDSessionHost, RDGateway, RDWebAccess, RDPublishing, RDRedirector."},
				{Key: "connection_broker", Label: "RD Connection Broker FQDN (optional)", InputType: "text", Placeholder: "rds01.firma.intern"},
			},
			CredentialFields: []targetFieldSpec{},
		},
		{
			Type:              "agent_windows_iis",
			Name:              "Microsoft IIS (HTTPS SNI Site-Binding)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Importiert in den Windows Machine Store und aktualisiert das HTTPS/SNI-Binding der gewählten IIS-Site.",
			ConfigFields: []targetFieldSpec{
				{Key: "site_name", Label: "IIS Site Name", InputType: "text", Required: true, DefaultVal: "Default Web Site"},
				{Key: "host_header", Label: "Host-Header (SNI, optional)", InputType: "text", Placeholder: "app.firma.intern"},
				{Key: "port", Label: "HTTPS Port", InputType: "number", DefaultVal: 443},
				{Key: "remove_replaced", Label: "Ersetztes Zertifikat entfernen", InputType: "checkbox", DefaultVal: false, Hint: removeReplacedHint},
			},
			CredentialFields: []targetFieldSpec{},
		},
		{
			Type:              "agent_windows_iis_ccs",
			Name:              "Microsoft IIS Central Certificate Store (CCS)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Legt pro DNS-Name eine PFX-Datei (www.firma.ch.pfx, Wildcard _.firma.ch.pfx) in den Ordner des zentralen Zertifikatspeichers. IIS lädt sie selbst, Bindings bleiben unverändert.",
			ConfigFields: []targetFieldSpec{
				{Key: "ccs_path", Label: "CCS-Ordner (lokal oder UNC)", InputType: "text", Required: true, Placeholder: `\\fileserver\iis-certs`,
					Hint: "Derselbe Ordner wie unter IIS > Zentralisierter Zertifikatspeicher. Das Agent-Dienstkonto braucht Schreibrecht (bei einer Freigabe: das Computerkonto)."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "pfx_password", Label: "PFX-Passwort des Zertifikatspeichers", InputType: "password", Required: true,
					Hint: "Das in IIS hinterlegte Kennwort für private Schlüssel; alle PFX-Dateien im Speicher nutzen es."},
			},
		},
		{
			Type:              "agent_linux",
			Name:              "Lokaler Linux-Dienst (NGINX / Postfix / HAProxy)",
			Category:          "agent_local",
			DefaultMode:       "agent_local",
			SupportsSiteRelay: false,
			Description:       "Schreibt Zertifikat & Key lokal über den Linux-Agenten ohne eingehenden SSH-Port und führt optional einen Reload-Befehl aus.",
			ConfigFields: []targetFieldSpec{
				{Key: "fullchain_path", Label: "Lokaler Fullchain-Pfad", InputType: "text", Required: true, DefaultVal: "/etc/ssl/autocert/fullchain.pem"},
				{Key: "privkey_path", Label: "Lokaler Private-Key-Pfad", InputType: "text", Required: true, DefaultVal: "/etc/ssl/autocert/privkey.pem"},
				{Key: "combined_pem_path", Label: "Kombiniertes PEM-Bundle (optional, z. B. HAProxy)", InputType: "text", Placeholder: "/etc/haproxy/certs/autocert.pem"},
				{Key: "test_command", Label: "Pre-Reload Testbefehl (optional)", InputType: "text", Placeholder: "nginx -t",
					Hint: "Wird vor Reload ausgeführt; bei Fehler erfolgt automatischer Rollback der Zertifikatsdateien."},
				{Key: "reload_command", Label: "Reload-Befehl (optional)", InputType: "text", DefaultVal: "systemctl reload nginx", Hint: "Erlaubt sind systemctl reload/restart, service … reload, nginx -s reload und apachectl graceful; weitere gibt der Betreiber am Agent mit AUTOCERT_AGENT_ALLOWED_RELOAD frei. Leer lassen, wenn der Dienst die Dateien selbst neu liest."},
			},
			CredentialFields: []targetFieldSpec{},
		},
	}
}

func (p *Platform) handleListTargetTemplates(w http.ResponseWriter, r *http.Request, _ *auth.SessionClaims) {
	lang := string(i18n.FromRequest(r))
	writeJSON(w, http.StatusOK, append(localizeTargetTemplates(buildTargetTemplates(), lang), moduleTargetTemplates(lang)...))
}
