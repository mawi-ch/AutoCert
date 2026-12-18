# AutoCert (`v0.9.14-alpha`)

[Deutsch](./README.de.md) · [English](./README.md)

**Mandantenfähige Enterprise-Plattform für öffentliches & internes Zertifikats-Lifecycle-Management (ACME DNS-01 inkl. Schweizer DNS-Templates, eigene 2-Stufen-PKI/Sub-CA, CRL/OCSP, `.pfx`-Tresor, Agentless-Push & Site-Relay-Agent) – ohne eingehende Firewall-Ports.**

> **Projektstatus:** Aktive Alpha-Entwicklung. Alle Änderungen sind im [**Changelog**](./docs/de/changelog.md) dokumentiert; die Komponentenstückliste liegt als CycloneDX-1.5-SBOM unter [**SBOM.cdx.json**](./SBOM.cdx.json) vor.

> [!WARNING]
> **Alpha-Software – viele Funktionen sind nicht getestet.** Viele Konnektoren, DNS-Provider und Integrationen wurden noch nicht gegen echte Systeme geprüft. Probiere AutoCert zuerst in einer Testumgebung aus und sichere deine Zertifikate und Schlüssel. Die Nutzung erfolgt auf eigenes Risiko – siehe [Haftungsausschluss](#haftungsausschluss).

---

## Highlights & Kernfunktionen

- **Null eingehende Firewall-Ports aus dem Internet:** Öffentliche Einzel-FQDN- und Wildcard-Zertifikate (`*.firma.ch`) von **Let's Encrypt** (Staging & Prod), **ZeroSSL**, **Google Trust Services** oder kommerziellen CAs (**SwissSign, Sectigo, DigiCert via ACME + EAB**) werden rein ausgehend per **DNS-01** bezogen.
- **Schweizer (CH) & DACH DNS-01 Vorlagen:** Eingebaut: Windows/BIND RFC 2136 (TSIG), Windows-DNS über den Agent und Webhook. Als signierte **Erweiterungsmodule** aus dem offiziellen Katalog (getrennt von AutoCert aktualisierbar, ungetestet): Infomaniak, hosttech, Exoscale, Cloudflare, Azure DNS, Hetzner, IONOS, netcup, PowerDNS, Infoblox, deSEC, DigitalOcean, Route 53, GoDaddy, Gandi, Porkbun. Geführte **CNAME-Delegations-Vorlagen** mit Live-DNS-Prüfer für Hostpoint, cyon, Metanet, Hoststar und Swisscom/SWITCH – AutoCert braucht so keine Schreibrechte auf produktiven Haupt-DNS-Zonen.
- **Integrierte 2-stufige Enterprise-PKI, Tresor & Sperrlisten:** Eigene Root-CA (per Argon2id-Passphrase *Offline-at-Rest* gesperrt) + Issuing Sub-CAs – oder Sub-CA unter Microsoft AD CS / Offline-Root per CSR. Zertifikats-Tresor mit auditiertem PKCS#12/PEM-Export, Import, **RFC-8555 Interner ACME-Server** mit EAB-Policies, **CRL & OCSP** inkl. 5 Push-Publishern (AD LDAP-CDP, SMB, SFTP/SCP, S3/Blob, REST-Webhook).
- **Alle On-Prem-Zielsysteme & Site-Relay für andere Netze:** Agentless Push – eingebaut per SSH (NGINX/Apache, HAProxy), WinRM und Webhook; Hersteller-APIs als signierte Erweiterungsmodule aus dem offiziellen Katalog (ungetestet: FortiGate, FortiMail, FortiPAM, NetScaler, Palo Alto, Sophos, Kemp, F5, Synology, Proxmox, vCenter, Azure Key Vault, OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes, HashiCorp Vault u. a.) – und der **mTLS-gesicherte `autocert-agent`** (Windows & Linux) für DCs, Exchange, NPS, RDS, IIS sowie Site-Relay für andere Netze (Segmente, Filialen, Partner- oder Kundennetze), auch ohne VPN.
- **Sicherheit:** Argon2id + TOTP-MFA mit Recovery-Codes und Passwortrichtlinie, Active Directory (LDAPS) & Entra ID (OIDC), widerrufbare Sitzungen (Idle-Timeout, `token_version`), granulares RBAC (inkl. getrennter Berechtigung für den Schlüssel-Export), Rate-Limiting und Bruteforce-Schutz, IP-Allowlist je Listener, **SHA-256-Hashketten-Audit-Log mit HMAC**, versiegelte Geheimnisse (AES-256-GCM Envelope Encryption, schaltbar).
- **Betrieb:** React-19/Tailwind-WebGUI (Deutsch/Englisch, Dark/Light) per `embed.FS` im Go-Binary, eingebettetes SQLite (kein externer Datenbankserver, auch ohne Docker), Monitoring für PRTG / Checkmk / Prometheus und PSA-Tickets.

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
cp .env.example .env            # anpassen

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
| 01 Einführung & Netzwerkkarte | [de](./docs/de/01-introduction-and-network.md) | [en](./docs/en/01-introduction-and-network.md) |
| 02 Installation, Härtung & Updates | [de](./docs/de/02-installation-and-hardening.md) | [en](./docs/en/02-installation-and-hardening.md) |
| 03 Öffentliche Zertifikate & DNS | [de](./docs/de/03-public-certificates-and-dns.md) | [en](./docs/en/03-public-certificates-and-dns.md) |
| 04 Interne PKI, ACME & CRL | [de](./docs/de/04-internal-pki-acme-and-crl.md) | [en](./docs/en/04-internal-pki-acme-and-crl.md) |
| 05 Konnektoren, Agent & Site-Relay | [de](./docs/de/05-target-connectors-and-agent.md) | [en](./docs/en/05-target-connectors-and-agent.md) |
| 06 Monitoring & Betrieb | [de](./docs/de/06-monitoring-and-operations.md) | [en](./docs/en/06-monitoring-and-operations.md) |
| 07 SBOM & Komponenten | [de](./docs/de/07-sbom-and-components.md) | [en](./docs/en/07-sbom-and-components.md) |
| 08 Erweiterungsmodule | [de](./docs/de/08-extension-modules.md) | [en](./docs/en/08-extension-modules.md) |
| 09 Architektur & Sicherheitskonzept | [de](./docs/de/09-architecture.md) | [en](./docs/en/09-architecture.md) |
| Changelog | [de](./docs/de/changelog.md) | [en](./docs/en/changelog.md) |

Hintergrund: [Planungsentscheidungen](./docs/de/design-decisions.md) ([en](./docs/en/design-decisions.md)) – das ursprüngliche Entscheidungsprotokoll, nicht Teil des Handbuchs.

---

## Lizenz

Copyright 2026 Marco Widmer. Lizenziert unter der [Apache License, Version 2.0](./LICENSE) – siehe auch [NOTICE](./NOTICE).

## Haftungsausschluss

AutoCert wird „wie besehen“ (as is) bereitgestellt, ohne jede ausdrückliche oder stillschweigende Gewährleistung, insbesondere ohne Gewähr für Marktgängigkeit, Eignung für einen bestimmten Zweck oder Nichtverletzung von Rechten Dritter. Soweit gesetzlich zulässig, lehnt der Autor **jede Haftung** für Schäden oder Verluste ab, die aus der Nutzung dieser Software oder im Zusammenhang damit entstehen – insbesondere für abgelaufene, falsch ausgestellte oder gesperrte Zertifikate, Betriebsunterbrüche, Datenverlust, Sicherheitsvorfälle oder offengelegte Schlüssel.

AutoCert ist Alpha-Software, und viele Funktionen sind nicht getestet. Du bist selbst dafür verantwortlich, die Eignung für deine Umgebung zu prüfen, AutoCert vor dem produktiven Einsatz zu testen und Sicherungen anzulegen.

Massgeblich ist der englische Lizenztext in [LICENSE](./LICENSE).
