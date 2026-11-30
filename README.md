# AutoCert

**Mandantenfähige Enterprise-Plattform für öffentliches & internes Zertifikats-Lifecycle-Management (ACME, eigene PKI/Sub-CA, CRL/OCSP, Agentless-Push & Site-Relay-Agent) – ohne eingehende Firewall-Ports.**

---

## Highlights & Kernfunktionen

- **Null eingehende Firewall-Ports aus dem Internet:** Öffentliche Einzel-FQDN- und Wildcard-Zertifikate (`*.domain.tld`) von **Let's Encrypt**, **ZeroSSL**, **Google Trust Services** oder kommerziellen CAs (**ACME + EAB**) werden rein ausgehend per **DNS-01** bezogen – inklusive sicherer **CNAME-Delegation** auf eine isolierte Challenge-Zone.
- **Integrierte 2-stufige Enterprise-PKI & Interner ACME-Server:**
  - Eigene **Root-CA** (im Regelbetrieb per Argon2id-Passphrase gesperrt / *Offline-at-Rest*) + **Issuing Sub-CAs** – oder Betrieb als Sub-CA unter einer bestehenden Unternehmens-Root-CA (z. B. **Microsoft AD CS** per CSR).
  - **RFC-8555 Interner ACME-Server** mit granularen **EAB-Policies** (FQDN-/Wildcard- & Quell-IP-Bindung, optional *Pre-Authorized* ohne Port-80-Öffnung für Synology DSM, Windows `win-acme`, Linux `certbot`).
  - **Sperrlisten (CRL) & OCSP-Responder:** Automatische Generierung in **DER (`.crl`)**, **PEM**, **JSON** und **CSV** über dedizierten Read-Only-HTTP-Port plus automatisierter Push via **SFTP/SCP**, **S3/Blob**, **SMB**, **REST/Webhook** und direkt in **Active Directory (LDAP-CDP)**.
- **Alle On-Prem-Zielsysteme & Kunden-Site-Relay:**
  - **Agentless Push:** FortiGate (FortiOS REST-API inkl. VDOMs), FortiMail, FortiPAM, Citrix NetScaler (NITRO REST-API), NGINX & Apache (SSH mit Pre-Check & Auto-Rollback), WinRM-JEA sowie Cloud-/Webhook-Ziele.
  - **Tier-0-sicherer `autocert-agent` (Windows & Linux):** Installiert Zertifikate lokal ohne zentrale Admin-Credentials auf **Windows Domain Controllern (LDAPS/KDC Sofort-Reload)**, **Microsoft Exchange**, **Windows NPS (RADIUS 802.1X EAP-Binding)**, **Microsoft RDS / Terminalserver (Gateway, Web, Broker, Session Host)** und **IIS**.
  - **Site-Relay-Modus für Mandantennetze ohne VPN:** Ein einzelner ausgehend per HTTPS/mTLS verbundener Agent im Kundennetz übernimmt dort lokal den Rollout auf Appliances, AD-CRL-Updates und lokale TLS-Port-Prüfungen.
- **Kompromisslose Sicherheit & Multi-Tenancy:**
  - Strikte **3-Port-Listener-Trennung** (`8443` Admin Web/CLI, `8444` ACME & Agent mTLS, `8080` Read-Only CRL/OCSP).
  - Harte Mandantentrennung durch **PostgreSQL 17 Row-Level Security (RLS)** und **AES-256-GCM Envelope Encryption** (eigener `DEK` pro Mandant + `AAD`-Bindung).
  - Anmeldung lokal (**Argon2id + TOTP MFA**), per **Active Directory (LDAPS)** und **Microsoft Entra ID (OIDC/PKCE)** inkl. IP-Allowlist & Bruteforce-Schutz.
  - Manipulationssicheres **SHA-256 Hash-Chain Audit-Log** & **Ed25519-signierte Agent-Auto-Updates**.
- **Live-TLS-Validierung, Monitoring & PSA-Tickets:**
  - Prüft aktiv **HTTPS, LDAPS (636), SMTP/STARTTLS (25/465/587), IMAPS (993) und RDP (3389)** inkl. **Soll/Ist-Thumbprint-Abgleich**.
  - Alarme per **SMTP/M365**, **Microsoft Teams**, **Syslog/CEF**, zustandsbasierte **Ticket-/PSA-Webhooks** (Auto-Create & Auto-Resolve) sowie Sensor-APIs für **PRTG, Checkmk, Zabbix und Prometheus**.

---

## Schnellstart (Docker Compose)

```bash
# 1. Repository klonen
git clone git@github.com:mawi-ch/AutoCert.git
cd AutoCert

# 2. Master-Key (32 Byte Hex) für Envelope Encryption erzeugen & Konfiguration anlegen
mkdir -p secrets data backups
openssl rand -hex 32 > secrets/autocert_master_key
chmod 600 secrets/autocert_master_key
cp .env.example .env

# 3. Gehärteten Container-Stack starten
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
```

Nach dem Start stehen die drei getrennten Schnittstellen bereit:
- **Admin Web-UI & CLI-API:** `https://localhost:8443`
- **Interner ACME- & Agent-Server:** `https://localhost:8444`
- **CRL- & OCSP-Dienst (RFC 5280 HTTP):** `http://localhost:8080`

---

## Dokumentation

Die vollständige deutsche Dokumentation befindet sich im Verzeichnis [`docs/`](./docs):

1. [**00 – Design-Interview & Architekturentscheidungen**](./docs/00-design-interview.md)
2. [**01 – Architektur- & Implementierungsplan**](./docs/01-implementierungsplan.md)
3. [**02 – Installation, Linux-VM-Härtung, Auto-Updates & Backup**](./docs/02-installation-und-haertung.md)
4. [**03 – Öffentliche Zertifikate, DNS-01 & CNAME-Delegation**](./docs/03-oeffentliche-zertifikate-und-dns.md)
5. [**04 – Interne PKI, Sub-CA, ACME-EAB & Sperrlisten (CRL/OCSP/AD-CDP)**](./docs/04-interne-pki-acme-und-crl.md)
6. [**05 – Zielsystem-Konnektoren, Windows/Linux-Agent & Site-Relay**](./docs/05-zielsystem-konnektoren-und-agent.md)
7. [**06 – Monitoring (PRTG/Checkmk/Prometheus), PSA-Tickets & Betrieb**](./docs/06-monitoring-prtg-und-betrieb.md)

---

## Lizenz

Proprietär / Interne Eigenentwicklung (`mawi-ch`). Alle Rechte vorbehalten.
