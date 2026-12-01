# AutoCert (`v0.4.0-alpha`)

**Mandantenfähige Enterprise-Plattform für öffentliches & internes Zertifikats-Lifecycle-Management (ACME DNS-01 inkl. Schweizer DNS-Templates, eigene 2-Stufen-PKI/Sub-CA, CRL/OCSP, `.pfx`-Tresor, Agentless-Push & Site-Relay-Agent) – ohne eingehende Firewall-Ports.**

> **Projektstatus:** Aktive Alpha-Entwicklung (`v0.4.0-alpha`). Alle Änderungen pro Etappe sind im [**CHANGELOG.md**](./CHANGELOG.md) dokumentiert; die vollständige Komponentenstückliste liegt als CycloneDX-1.5-SBOM unter [**SBOM.cdx.json**](./SBOM.cdx.json) vor.

---

## Highlights & Kernfunktionen

- **Null eingehende Firewall-Ports aus dem Internet:** Öffentliche Einzel-FQDN- und Wildcard-Zertifikate (`*.firma.ch`) von **Let's Encrypt** (Staging & Prod), **ZeroSSL**, **Google Trust Services** oder kommerziellen CAs (**SwissSign, Sectigo, DigiCert via ACME + EAB**) werden rein ausgehend per **DNS-01** bezogen.
- **Schweizer (CH) & DACH DNS-01 Vorlagen:**
  - Native REST-API-Integration für 🇨🇭 **Infomaniak** und 🇨🇭 **Exoscale (Zürich/Genf)** sowie **Cloudflare, Microsoft Azure DNS, Hetzner, IONOS, netcup, PowerDNS/Infoblox, Windows/BIND RFC 2136 (TSIG)** und **Webhook**.
  - Geführte **CNAME-Delegations-Vorlagen** inkl. Live-DNS-Prüfer für 🇨🇭 **Hostpoint**, 🇨🇭 **cyon (`my.cyon.ch`)**, 🇨🇭 **Metanet**, 🇨🇭 **Hoststar** und 🇨🇭 **Swisscom / SWITCH** – AutoCert benötigt so **keine Schreibrechte auf produktiven Haupt-DNS-Zonen**.
- **Integrierte 2-stufige Enterprise-PKI, Tresor & Sperrlisten:**
  - Eigene **Root-CA** (im Regelbetrieb per Argon2id-Passphrase *Offline-at-Rest* gesperrt) + **Issuing Sub-CAs** – oder Einbindung als Sub-CA unter **Microsoft AD CS / Offline-Root-CA** per CSR-Workflow.
  - **Zertifikats-Tresor** mit Suchfilter, Detail-Ansicht, **auditiertem PKCS#12 (`.pfx`) & PEM-Export** sowie **Import bestehender `.pfx`-/PEM-Zertifikate**.
  - **RFC-8555 Interner ACME-Server** mit granularen **EAB-Policies** (auch ohne Port 80 nutzbar für Synology DSM, Windows `win-acme`, Linux `certbot`).
  - **CRL & OCSP-Responder** (DER `.crl`, PEM, JSON, CSV auf Read-Only HTTP `:8080`) inkl. 5 automatischer Push-Publisher (**Active Directory LDAP-CDP**, **Windows SMB**, **SFTP/SCP**, **S3/Blob**, **REST-Webhook**).
- **Alle On-Prem-Zielsysteme & Kunden-Site-Relay:**
  - **Agentless Push:** FortiGate (FortiOS REST-API), FortiMail, FortiPAM, Citrix NetScaler (NITRO REST-API), NGINX & Apache (SSH mit Auto-Rollback), WinRM-JEA & Cloud/Webhook.
  - **Tier-0-sicherer `autocert-agent` (Windows & Linux):** Lokale Installation ohne zentrale Admin-Credentials auf **Windows DCs (LDAPS/RootDSE)**, **Exchange**, **Windows NPS (RADIUS 802.1X)**, **RDS / Terminalserver**, **IIS** sowie **Site-Relay-Modus** für entfernte Kundennetze ohne VPN.
- **Moderne React/Tailwind-Oberfläche & Schaltbare PostgreSQL-Verschlüsselung:**
  - **React 19 + TypeScript + Tailwind CSS v4 + Lucide Icons** WebGUI (Deutsch/Englisch, Dark/Light-Mode), beim Multi-Stage-Build direkt per `embed.FS` ins Go-Binary eingebettet.
  - **PostgreSQL 17 mit Row-Level Security (RLS)** und **live ein-/ausschaltbarer Feldverschlüsselung** (`AES-256-GCM` Envelope `v=1` vs. Klartext `v=0` inkl. verlustfreier Live-Migration).
  - Lokale Anmeldung mit **Argon2id + TOTP-MFA (QR-Code)**, **Active Directory (LDAPS)** & **Microsoft Entra ID (OIDC/PKCE)**, **SHA-256 Hash-Chain Audit-Log** sowie **PRTG / Checkmk / Prometheus** & **PSA-Ticket**-Schnittstellen.

---

## Schnellstart (Docker Compose)

```bash
# 1. Repository klonen
git clone git@github.com:mawi-ch/AutoCert.git
cd AutoCert

# 2. Master-Key (32 Byte Hex) erzeugen & .env anlegen
mkdir -p secrets data backups
openssl rand -hex 32 > secrets/autocert_master_key
chmod 600 secrets/autocert_master_key
cp .env.example .env

# 3. Multi-Stage Stack (React UI + Go Tests + Distroless Server + PostgreSQL 17) starten
docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
```

Schnittstellen nach dem Start:
- **Admin WebGUI & CLI-API:** `https://localhost:8443`
- **Interner ACME- & Site-Relay-Server:** `https://localhost:8444`
- **RFC-5280 CRL- & OCSP-Dienst (HTTP Read-Only):** `http://localhost:8080`

---

## Dokumentation, Changelog & SBOM

- [**CHANGELOG.md**](./CHANGELOG.md) – Versionshistorie (`0.1.0-alpha` bis `0.4.0-alpha`) & Roadmap
- [**SBOM.cdx.json**](./SBOM.cdx.json) – Maschinenlesbare CycloneDX 1.5 Software Bill of Materials
- [**00 – Design-Interview & Architekturentscheidungen**](./docs/00-design-interview.md)
- [**01 – Architektur- & Implementierungsplan**](./docs/01-implementierungsplan.md)
- [**02 – Installation, Linux-VM-Härtung, Schaltbare DB-Crypto & Updates**](./docs/02-installation-und-haertung.md)
- [**03 – Öffentliche Zertifikate, Schweizer DNS-Templates & CNAME-Delegation**](./docs/03-oeffentliche-zertifikate-und-dns.md)
- [**04 – Interne PKI, Tresor (.pfx-Export/Import), ACME-EAB & CRL/AD-CDP**](./docs/04-interne-pki-acme-und-crl.md)
- [**05 – Zielsystem-Konnektoren, Windows/Linux-Agent & Site-Relay**](./docs/05-zielsystem-konnektoren-und-agent.md)
- [**06 – Monitoring (PRTG/Checkmk/Prometheus), PSA-Tickets & Betrieb**](./docs/06-monitoring-prtg-und-betrieb.md)
- [**07 – SBOM & Komponenten-/Lizenzverzeichnis**](./docs/07-sbom-und-komponentenverzeichnis.md)
