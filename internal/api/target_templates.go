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
	Category          string            `json:"category"`     // appliance, webserver_cloud, agent_local
	DefaultMode       string            `json:"default_mode"` // direct, site_relay, agent_local
	SupportsSiteRelay bool              `json:"supports_site_relay"`
	Description       string            `json:"description"`
	ConfigFields      []targetFieldSpec `json:"config_fields"`
	CredentialFields  []targetFieldSpec `json:"credential_fields"`
}

func buildTargetTemplates() []targetTemplate {
	return []targetTemplate{
		{
			Type:              "fortigate",
			Name:              "Fortinet FortiGate (REST API v2)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Importiert Zertifikate per FortiOS API und bindet SSL-VPN, Admin-GUI und Firewall-VIPs unterbrechungsfrei um.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "Management URL", InputType: "text", Required: true, Placeholder: "https://fw01.intern.lan:8443"},
				{Key: "vdom", Label: "VDOM", InputType: "text", Required: false, DefaultVal: "root", Placeholder: "root", Hint: "Virtuelle Domain der FortiGate; ohne VDOM-Betrieb bleibt es bei „root“."},
				{Key: "bind_sslvpn", Label: "An SSL-VPN Portal binden", InputType: "checkbox", DefaultVal: true},
				{Key: "bind_admin_gui", Label: "An Admin-HTTPS GUI binden", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_token", Label: "FortiOS REST API Token", InputType: "password", Required: true, Placeholder: "FortiGate API-Admin Bearer Token"},
			},
		},
		{
			Type:              "fortimail",
			Name:              "Fortinet FortiMail (SMTP / Webmail)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Installiert lokale Zertifikate auf FortiMail Mail-Gateways und setzt optional das Default-SMTP-Zertifikat.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "FortiMail URL", InputType: "text", Required: true, Placeholder: "https://mailgw01.intern.lan"},
				{Key: "set_default_smtp", Label: "Als Standard-SMTP/STARTTLS Zertifikat aktivieren", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_token", Label: "FortiMail API Token", InputType: "password", Required: true, Placeholder: "REST API Token"},
			},
		},
		{
			Type:              "fortipam",
			Name:              "Fortinet FortiPAM (ZTNA & Admin)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Automatisiert Zertifikate auf FortiPAM für Admin-GUI und ZTNA/PAM-Web-Portal.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "FortiPAM URL", InputType: "text", Required: true, Placeholder: "https://pam01.intern.lan"},
				{Key: "bind_admin_gui", Label: "An Admin-GUI binden", InputType: "checkbox", DefaultVal: true},
				{Key: "bind_pam_gateway", Label: "An PAM/ZTNA Web-Portal binden", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_token", Label: "FortiPAM API Token", InputType: "password", Required: true, Placeholder: "REST API Token"},
			},
		},
		{
			Type:              "netscaler",
			Name:              "Citrix NetScaler / ADC (NITRO API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Lädt Cert/Key nach /nsconfig/ssl, aktualisiert das bestehende sslcertkey-Objekt ohne Session-Abbruch und speichert die Config.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "NSIP Management URL", InputType: "text", Required: true, Placeholder: "https://adc01.intern.lan"},
				{Key: "certkey_name", Label: "SSL CertKey Objektname", InputType: "text", Required: true, Placeholder: "wildcard_firma_ch", Hint: "Name des bestehenden certkey-Objekts (show ssl certKey). Es wird aktualisiert, nicht neu angelegt."},
				{Key: "save_config", Label: "Running-Config persistent speichern (save ns config)", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "NITRO Benutzername", InputType: "text", Required: true, Placeholder: "autocert-nitro"},
				{Key: "password", Label: "NITRO Passwort", InputType: "password", Required: true, Placeholder: "NITRO API Passwort"},
			},
		},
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
			Type:              "proxmox_ve",
			Name:              "Proxmox VE (REST API / pveproxy)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Installiert das Zertifikat per Proxmox REST API (/certificates/custom) und startet pveproxy automatisch neu.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "Proxmox Management URL", InputType: "text", Required: true, Placeholder: "https://pve01.example.com:8006"},
				{Key: "node", Label: "Node-Name", InputType: "text", Required: true, DefaultVal: "pve01", Placeholder: "pve01", Hint: "Name des Knotens wie in der Proxmox-Oberfläche links (Datacenter › Knoten)."},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_token", Label: "PVE API Token (user@pam!tokenid=uuid)", InputType: "password", Required: true, Placeholder: "root@pam!autocert=xxxxxxxx-xxxx-...", Hint: "Datacenter › Permissions › API Tokens. Der Token braucht Sys.Modify auf dem Knoten."},
			},
		},
		{
			Type:              "proxmox_pbs",
			Name:              "Proxmox Backup Server (REST API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Aktualisiert das TLS-Zertifikat auf Proxmox Backup Server (Port 8007) per API-Token.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "PBS Management URL", InputType: "text", Required: true, Placeholder: "https://pbs01.example.com:8007"},
				{Key: "node", Label: "Node-Name", InputType: "text", Required: false, DefaultVal: "localhost"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_token", Label: "PBS API Token (user@pbs!tokenid:secret)", InputType: "password", Required: true, Placeholder: "admin@pbs!autocert:..."},
			},
		},
		{
			Type:              "vmware_vcenter",
			Name:              "VMware vCenter Server (vSphere REST API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Ersetzt das Machine-SSL-Zertifikat über die vSphere REST API (/api/vcenter/certificate-management/vcenter/tls).",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "vCenter URL", InputType: "text", Required: true, Placeholder: "https://vcenter.example.com"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "vSphere Admin Benutzer", InputType: "text", Required: true, Placeholder: "administrator@vsphere.local"},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "vmware_esxi",
			Name:              "VMware ESXi Host (HTTPS / rhttpproxy)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Aktualisiert das Host-Zertifikat auf Standalone-ESXi-Hosts (unterstützt auch Site-Relay im Management-VLAN).",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "ESXi Host URL", InputType: "text", Required: true, Placeholder: "https://esxi01.example.com"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "ESXi Benutzer", InputType: "text", Required: true, DefaultVal: "root"},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "paloalto_panos",
			Name:              "Palo Alto Networks PAN-OS (XML API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Importiert Zertifikat & Private Key über die PAN-OS XML API und führt optional einen Commit aus.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "PAN-OS Management URL", InputType: "text", Required: true, Placeholder: "https://pa01.example.com"},
				{Key: "cert_name", Label: "Zertifikatsname auf PAN-OS", InputType: "text", Required: false, Placeholder: "autocert-wildcard"},
				{Key: "commit", Label: "Konfiguration automatisch committen", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "api_key", Label: "PAN-OS XML API Key", InputType: "password", Required: true},
			},
		},
		{
			Type:              "kemp_loadmaster",
			Name:              "Progress Kemp LoadMaster (REST API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Aktualisiert Zertifikate auf Kemp LoadMaster unterbrechungsfrei über /access/addcert.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "LoadMaster URL", InputType: "text", Required: true, Placeholder: "https://kemp01.example.com"},
				{Key: "cert_name", Label: "Zertifikatsname", InputType: "text", Required: false, Placeholder: "autocert-vs"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "Benutzername (bal)", InputType: "text", Required: true, DefaultVal: "bal"},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "sophos_sfos",
			Name:              "Sophos Firewall SFOS (XML API)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Lädt PEM-Zertifikate per Sophos XML API auf XGS/XG Firewalls hoch.",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "Sophos Management URL (:4444)", InputType: "text", Required: true, Placeholder: "https://fw-sophos.example.com:4444"},
				{Key: "cert_name", Label: "Zertifikatsname in Sophos", InputType: "text", Required: false, Placeholder: "AutoCert_TLS"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "API-Admin Benutzer", InputType: "text", Required: true, DefaultVal: "admin"},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "synology_dsm",
			Name:              "Synology DSM (WebAPI SYNO.Core.Certificate)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Importiert Zertifikate direkt über die Synology DSM WebAPI (alternativ zum ACME-Pull auf :8444).",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "DSM URL (:5001)", InputType: "text", Required: true, Placeholder: "https://nas01.example.com:5001"},
				{Key: "description", Label: "Zertifikats-Beschreibung", InputType: "text", DefaultVal: "AutoCert"},
				{Key: "set_as_default", Label: "Als Standard-Zertifikat setzen", InputType: "checkbox", DefaultVal: true},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "DSM Admin Benutzer", InputType: "text", Required: true},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
			},
		},
		{
			Type:              "f5_bigip",
			Name:              "F5 BIG-IP (iControl REST)",
			Category:          "appliance",
			DefaultMode:       "direct",
			SupportsSiteRelay: true,
			Description:       "Installiert Zertifikat & Key über die F5 iControl REST API (/mgmt/tm/sys/crypto).",
			ConfigFields: []targetFieldSpec{
				{Key: "base_url", Label: "BIG-IP Management URL", InputType: "text", Required: true, Placeholder: "https://bigip01.example.com"},
				{Key: "cert_name", Label: "Crypto-Objektname", InputType: "text", Required: false, Placeholder: "autocert-tls"},
				{Key: "insecure_skip_tls", Label: "Selbstsigniertes Bootstrap-Zertifikat erlauben", InputType: "checkbox", DefaultVal: false, Hint: "Nur für die Ersteinrichtung, solange das Gerät noch sein Werkszertifikat zeigt. Danach ausschalten – sonst wird die Gegenstelle nicht geprüft."},
			},
			CredentialFields: []targetFieldSpec{
				{Key: "username", Label: "REST Benutzer", InputType: "text", Required: true, DefaultVal: "admin"},
				{Key: "password", Label: "Passwort", InputType: "password", Required: true},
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
			},
			CredentialFields: []targetFieldSpec{},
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
