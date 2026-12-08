# AutoCert (`v0.9.5-alpha`)

[Deutsch](./README.md) · [English](./README.en.md)

**Mandantenfähige Enterprise-Plattform für öffentliches & internes Zertifikats-Lifecycle-Management (ACME DNS-01 inkl. Schweizer DNS-Templates, eigene 2-Stufen-PKI/Sub-CA, CRL/OCSP, `.pfx`-Tresor, Agentless-Push & Site-Relay-Agent) – ohne eingehende Firewall-Ports.**

> **Projektstatus:** Aktive Alpha-Entwicklung. Alle Änderungen sind im [**Changelog**](./docs/de/changelog.md) dokumentiert; die Komponentenstückliste liegt als CycloneDX-1.5-SBOM unter [**SBOM.cdx.json**](./SBOM.cdx.json) vor.

---

## Highlights & Kernfunktionen

- **Null eingehende Firewall-Ports aus dem Internet:** Öffentliche Einzel-FQDN- und Wildcard-Zertifikate (`*.firma.ch`) von **Let's Encrypt** (Staging & Prod), **ZeroSSL**, **Google Trust Services** oder kommerziellen CAs (**SwissSign, Sectigo, DigiCert via ACME + EAB**) werden rein ausgehend per **DNS-01** bezogen.
- **Schweizer (CH) & DACH DNS-01 Vorlagen:** Native REST-Integration für Infomaniak, Exoscale, Cloudflare, Azure DNS, Hetzner, IONOS, netcup, PowerDNS/Infoblox, Windows/BIND RFC 2136 (TSIG) und Webhook. Geführte **CNAME-Delegations-Vorlagen** mit Live-DNS-Prüfer für Hostpoint, cyon, Metanet, Hoststar und Swisscom/SWITCH – AutoCert braucht so keine Schreibrechte auf produktiven Haupt-DNS-Zonen.
- **Integrierte 2-stufige Enterprise-PKI, Tresor & Sperrlisten:** Eigene Root-CA (per Argon2id-Passphrase *Offline-at-Rest* gesperrt) + Issuing Sub-CAs – oder Sub-CA unter Microsoft AD CS / Offline-Root per CSR. Zertifikats-Tresor mit auditiertem PKCS#12/PEM-Export, Import, **RFC-8555 Interner ACME-Server** mit EAB-Policies, **CRL & OCSP** inkl. 5 Push-Publishern (AD LDAP-CDP, SMB, SFTP/SCP, S3/Blob, REST-Webhook).
- **Alle On-Prem-Zielsysteme & Kunden-Site-Relay:** Agentless Push (FortiGate, FortiMail, FortiPAM, NetScaler, NGINX/Apache, Proxmox, VMware, Palo Alto, HAProxy, Kemp, Sophos, Synology, F5, WinRM-JEA, Webhook) und der **mTLS-gesicherte `autocert-agent`** (Windows & Linux) für DCs, Exchange, NPS, RDS, IIS sowie Site-Relay für entfernte Kundennetze ohne VPN.
- **Sicherheit:** Argon2id + TOTP-MFA mit Recovery-Codes und Passwortrichtlinie, Active Directory (LDAPS) & Entra ID (OIDC), widerrufbare Sitzungen (Idle-Timeout, `token_version`), granulares RBAC (inkl. getrennter Berechtigung für den Schlüssel-Export), Rate-Limiting und Bruteforce-Schutz, IP-Allowlist je Listener, **SHA-256-Hashketten-Audit-Log mit HMAC**, versiegelte Geheimnisse (AES-256-GCM Envelope Encryption, schaltbar).
- **Betrieb:** React-19/Tailwind-WebGUI (Deutsch/Englisch, Dark/Light) per `embed.FS` im Go-Binary, PostgreSQL 17 (RLS) **oder** eingebettetes SQLite für den Einzelserver-Betrieb ohne Docker, Monitoring für PRTG / Checkmk / Prometheus und PSA-Tickets.

### Listener

| Port | Zweck |
| :--- | :--- |
| `8443` | Admin-WebGUI & REST-API (HTTPS) |
| `8444` | Interner ACME-Server (HTTPS) |
| `8445` | Optional: Windows CA / AD Auto-Enrollment (HTTPS) |
| `8446` | Agent & Site-Relay (HTTPS, **mTLS Pflicht**) |
| `8080` | CRL & OCSP, nur lesend (HTTP) |

---

## Schnellstart (Docker Compose)

```bash
git clone git@github.com:mawi-ch/AutoCert.git
cd AutoCert

mkdir -p secrets data backups
openssl rand -hex 32 > secrets/autocert_master_key
chmod 600 secrets/autocert_master_key
cp .env.example .env            # anpassen (Standard: SQLite, PostgreSQL optional)

docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
```

Beim ersten Start wird ein Super-Admin angelegt. Ist `AUTOCERT_BOOTSTRAP_ADMIN_PASSWORD` leer, steht ein Einmal-Passwort in `data/initial-admin-password.txt` – beim ersten Login ändern, MFA wird empfohlen. Die WebGUI ist danach unter `https://localhost:8443` erreichbar.

Ohne Docker (SQLite, Linux-systemd oder Windows-Dienst): siehe [Kapitel 2](./docs/de/02-installation-and-hardening.md).

---

## Entwicklung

```bash
make help        # alle Ziele anzeigen
make check       # gofmt, go vet, staticcheck, Tests, TypeScript-Prüfung, i18n-Prüfung
make build       # Image bauen (führt Tests im Build aus)
```

Voraussetzungen: Go 1.26, Node 22. Mehrsprachigkeit: siehe [CONTRIBUTING.md](./CONTRIBUTING.md#internationalisierung-i18n).

---

## Dokumentation

Die Dokumentation liegt zweisprachig unter [`docs/de`](./docs/de) und [`docs/en`](./docs/en) (identische Dateinamen) und wird in die WebGUI eingebettet.

| Kapitel | Deutsch | English |
| :--- | :--- | :--- |
| 00 Design-Interview & Entscheidungen | [de](./docs/de/00-design-interview.md) | [en](./docs/en/00-design-interview.md) |
| 01 Architektur- & Implementierungsplan | [de](./docs/de/01-implementation-plan.md) | [en](./docs/en/01-implementation-plan.md) |
| 02 Installation, Härtung & Updates | [de](./docs/de/02-installation-and-hardening.md) | [en](./docs/en/02-installation-and-hardening.md) |
| 03 Öffentliche Zertifikate & DNS | [de](./docs/de/03-public-certificates-and-dns.md) | [en](./docs/en/03-public-certificates-and-dns.md) |
| 04 Interne PKI, ACME & CRL | [de](./docs/de/04-internal-pki-acme-and-crl.md) | [en](./docs/en/04-internal-pki-acme-and-crl.md) |
| 05 Konnektoren, Agent & Site-Relay | [de](./docs/de/05-target-connectors-and-agent.md) | [en](./docs/en/05-target-connectors-and-agent.md) |
| 06 Monitoring & Betrieb | [de](./docs/de/06-monitoring-and-operations.md) | [en](./docs/en/06-monitoring-and-operations.md) |
| 07 SBOM & Komponenten | [de](./docs/de/07-sbom-and-components.md) | [en](./docs/en/07-sbom-and-components.md) |
| Changelog | [de](./docs/de/changelog.md) | [en](./docs/en/changelog.md) |
