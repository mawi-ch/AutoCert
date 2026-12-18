# AutoCert – Architektur- und Design-Interview (Entscheidungsprotokoll)

Dieses Dokument protokolliert sämtliche Architektur-, Sicherheits- und Designentscheidungen aus der Planungsphase (`/grill-me` & `/plan`) für **AutoCert**.

> **Hinweis:** Dieses Protokoll ist Hintergrund und gehört nicht zum Handbuch. Es gibt die damaligen Entscheidungen wieder; das Listener-Modell ist inzwischen von drei auf fünf Listener gewachsen (eigener Agent-Listener `:8446`, optionaler Windows-CA-Listener `:8445`). Die aktuelle Architektur steht in [Kapitel 9](./09-architecture.md).

---

## Ausgangslage & Zielbild

Ziel ist eine sauber strukturierte, sichere, modulare, mandantenfähige und umfassend dokumentierte Eigenentwicklung für das automatisierte Zertifikatsmanagement (öffentlich & intern):
- **Keine eingehenden Firewall-Ports** aus dem Internet erforderlich.
- **Öffentliche Zertifikate** (Einzel-FQDNs & Wildcards) über Let's Encrypt, ZeroSSL oder kostenpflichtige ACME-CAs (EAB).
- **Interne PKI** (eigene Root-CA / Issuing Sub-CA oder Anbindung an bestehende Root-CA) inkl. internem **ACME-Server** (für Synology, Windows, Linux etc.) sowie **Sperrlisten (CRL/OCSP)** lokal und per automatischem Push an Drittsysteme.
- **Breite Zielsystem-Unterstützung:** Microsoft Exchange, FortiGate, FortiPAM, FortiMail, Windows Domain Controller (LDAPS/KDC), Windows NPS (RADIUS/802.1X), Microsoft RDS / Terminalserver, IIS, Apache, NGINX, Citrix NetScaler, Synology sowie Cloud-Schnittstellen.
- **Minimaler Pflegeaufwand** durch gehärtete Container-Basis, Auto-Updates und signierte Agent-Updates.
- **Administration** über modernes Web-UI und CLI mit lokaler Anmeldung (MFA), Active Directory (LDAPS) und Microsoft Entra ID (OIDC), IP-Freischaltung und Bruteforce-Schutz.
- **Monitoring & Audit:** Manipulationssicheres Logging, aktive Validierung der Zertifikatslaufzeiten auf den Zielsystemen und mehrkanalige Alarmierung inkl. Ticket-/Monitoring-Anbindung.

---

## Protokoll der 12 Architekturentscheidungen

### 1. Ausführungsplattform & Technologie-Basis
- **Frage:** Welche Ausführungsplattform und Technologie-Basis bevorzugst du für AutoCert?
- **Entscheidung:** **Gehärtetes Docker-Compose / Podman Setup auf schlanker Linux-VM (Go-Backend + modernes Web-UI, optional auch als natives Binary nutzbar).**
- **Begründung:** Go bietet erstklassige native Kryptografie-, X.509-, PKI- und ACME-Bibliotheken ohne fragile OpenSSL-Shell-Wrapper, kompiliert in speichersichere Single-Binaries (Server, CLI, Agent für Windows/Linux) und erlaubt Distroless-/Rootless-Container mit minimaler Angriffsfläche.

### 2. Öffentliche Zertifikate ohne eingehende Firewall-Ports (ACME & DNS-01)
- **Frage:** Wie sollen öffentliche Zertifikate validiert werden und welche CA-/DNS-Optionen brauchst du?
- **Entscheidung:** **Modulares Multi-DNS-Plugin-System (Cloudflare, Azure, Route53, Hetzner, Infoblox, PowerDNS, RFC 2136 etc.) INKL. sicherer CNAME-Delegation auf eine isolierte Challenge-Zone** (plus Unterstützung für Let's Encrypt, ZeroSSL & kommerzielle ACME-CAs via EAB).
- **Begründung:** DNS-01 benötigt ausschliesslich ausgehende HTTPS-/DNS-Verbindungen und erlaubt Wildcard-Zertifikate (`*.domain.tld`). Über CNAME-Delegation (`_acme-challenge.firma.ch -> _acme-challenge.acme-auth.firma.ch`) benötigt AutoCert keinerlei Schreibrechte auf produktiven Haupt-DNS-Zonen.

### 3. Interne PKI – CA-/Sub-CA-Architektur & Schlüsselschutz
- **Frage:** Wie soll die interne CA / Sub-CA aufgebaut und geschützt werden?
- **Entscheidung:** **Beides unterstützen: Eigene 2-stufige PKI (Root-CA mit Offline-/Passphrase-Option + Issuing Sub-CA) UND Einbindung als Sub-CA unter bestehender Root-CA (z. B. AD CS) via CSR.**
- **Begründung:** Erfüllt Enterprise-PKI-Standards (keine direkte End-Entity-Signierung durch eine Root-CA) und lässt sich sowohl auf der grünen Wiese als auch in bestehenden Active-Directory-PKI-Umgebungen einsetzen.

### 4. Sperrlisten (CRL / OCSP) & Übertragung auf Drittsysteme
- **Frage:** Wie sollen Sperrlisten (CRL/OCSP) bereitgestellt und auf Drittsysteme übertragen werden?
- **Entscheidung:** **Komplettpaket: Lokaler HTTP-CRL-Server (DER, PEM, JSON/CSV) + OCSP-Responder + automatischer Push via SFTP/SCP, S3/Blob, Webhook/REST SOWIE direkter Push in Active Directory (LDAP CRL Distribution Point) & SMB-Share.**
- **Begründung:** Stellt RFC-5280-konforme Erreichbarkeit ohne TLS-Deadlock sicher und versorgt sowohl DMZ-/Public-Webserver als auch interne Windows-/AD-Umgebungen vollautomatisch.

### 5. Interner ACME-Server – Autorisierung & Sicherheit
- **Frage:** Wie sollen sich interne Systeme am eigenen ACME-Server von AutoCert authentifizieren und validieren?
- **Entscheidung:** **ACME-Server mit EAB-Policies (FQDN- & IP-Bindung, optional Challenge-frei für Systeme ohne Port 80) PLUS klassisches HTTP-01 / DNS-01 / TLS-ALPN-01 mit Allow-/Denylists.**
- **Begründung:** Verhindert unautorisierte Zertifikatsanforderungen für kritische Infrastruktur (z. B. Domain Controller) und ermöglicht gleichzeitig Standard-ACME-Clients (Synology DSM, `win-acme`, `certbot`) den Bezug auch ohne geöffneten Port 80.

### 6. Deployment-Architektur für Zielsysteme (Push vs. Pull-Agent)
- **Frage:** Welches Verteilmodell bevorzugst du für die Installation der Zertifikate auf den Zielsystemen?
- **Entscheidung:** **Hybride Architektur: Agentless Push (REST/SSH/WinRM-JEA) für Appliances/Cloud/Linux PLUS schlanker Pull-Agent (`autocert-agent`) für Windows DCs, Exchange, NPS & RDS.**
- **Begründung:** Schützt Tier-0-/Tier-1-Systeme (Domain Controller, Exchange), da keinerlei Domain-Admin-Zugangsdaten auf dem zentralen Zertifikatsserver hinterlegt werden müssen.

### 7. Umfang & Staffelung der Zielsystem-Konnektoren
- **Frage:** Wie sollen wir die Zielsystem-Konnektoren staffeln und welche Cloud-Ziele sind relevant?
- **Entscheidung:** **Alle On-Prem-Konnektoren (inkl. FortiGate, FortiMail, FortiPAM, Citrix NetScaler, Windows DC, Exchange, Windows NPS, RDS/Terminalserver, IIS, Apache/NGINX, Synology) sind direkt komplett enthalten** (ergänzt um ein modulares Cloud-/Webhook-Interface).

### 8. Listener-Trennung, Authentifizierung & Mandantenfähigkeit
- **Frage:** Wie sollen Listener-Trennung, Authentifizierung und Mandanten-/Rollenmodell aufgebaut sein?
- **Entscheidung:** **Strikte 3-Port-Listener-Trennung (`8443` Admin, `8444` ACME/Agent, `8080` CRL/OCSP) + Local/AD/Entra Auth mit MFA & IP-Allowlist + volle Mandantenfähigkeit (Multi-Tenancy für mehrere getrennte Kunden/Organisationen).**

### 9. Erreichbarkeit getrennter Kunden-/Mandantennetze
- **Frage:** Wie erreicht die zentrale AutoCert-Instanz die Systeme der verschiedenen Mandanten?
- **Entscheidung:** **Beides: Direkter Zugriff (LAN/VPN) UND optionaler Site-Relay-Modus über den `autocert-agent` für entfernte Kundennetze ohne eingehende Firewall-Ports und ohne VPN.**
- **Begründung:** Ein einzelner ausgehend verbundener `autocert-agent` im Kundennetz kann dort lokal Appliances (FortiGate, FortiMail, FortiPAM, NetScaler, NGINX) bestücken, CRLs ins Kunden-AD schreiben und lokale TLS-Endpunkte prüfen.

### 10. Datenhaltung, Verschlüsselung ruhender Schlüssel & Neustarts
- **Frage:** Wie sollen Datenbank, ruhende Schlüssel (Secrets/CA-Keys) und Neustarts nach Updates gehandhabt werden?
- **Entscheidung:** **Eingebettetes SQLite mit strikter Mandanten-Isolation im Repository + AES-256-GCM Envelope Encryption (Auto-Unseal für Sub-CAs/Betrieb, separate Passphrase-Sperre für Root-CAs) + verschlüsselte Auto-Backups.**

### 11. Monitoring, Live-Zertifikats-Validierung, Audit & Alarmierung
- **Frage:** Wie sollen Überwachung, Live-Validierung und Alarmierung ausgestattet sein?
- **Entscheidung:** **Komplettpaket: Live-Port-Validierung (HTTPS, LDAPS, SMTP/STARTTLS, IMAPS, RDP inkl. Soll/Ist-Thumbprint-Abgleich) + Hash-verkettetes Audit-Log + Alarme via SMTP/M365, Teams/Webhook, Syslog/CEF, PRTG/Checkmk/Prometheus-API SOWIE zustandsbasierte Ticket-Erstellung via Webhook/API (PSA-Integration).**

### 12. Auto-Updates (Server & Agenten), Web-UI & Dokumentation
- **Frage:** Wie sollen Auto-Updates (Server & Agenten), UI-Einbettung und Dokumentationssprache gestaltet werden?
- **Entscheidung:** **Eingebettetes Web-UI via `embed.FS` (Deutsch/Englisch, kein Node.js im Produktivbetrieb), Server-Update mit Auto-Backup/Healthcheck-Rollback, Ed25519-signiertes Agent-Auto-Update & vollständige Dokumentation auf Deutsch und Englisch.**
