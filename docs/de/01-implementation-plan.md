# AutoCert – Architektur- und Implementierungsplan

## Zielbeschreibung

**AutoCert** ist eine eigenständige, mandantenfähige (Multi-Tenant), modulare und gehärtete Enterprise-Plattform für das vollautomatische Lifecycle-Management öffentlicher und interner X.509-Zertifikate – komplett **ohne eingehende Firewall-Freigaben aus dem Internet**.

Die Lösung vereint fünf Kernbereiche in einer wartungsarmen Architektur:
1. **Öffentlicher ACME-Manager (Outbound-Only):** Bezieht FQDN- und Wildcard-Zertifikate von Let's Encrypt, ZeroSSL, Google Trust Services oder kommerziellen Enterprise-CAs (via ACME + EAB) ausschliesslich über ausgehende Verbindungen mittels **DNS-01 Challenge** (inkl. sicherer **CNAME-Delegation** auf isolierte Challenge-Zonen).
2. **Interne Enterprise-PKI & Interner ACME-Server:** Integrierte 2-stufige PKI (eigene Root-CA mit Offline-/Passphrase-Sperre + Issuing Sub-CAs) sowie Unterstützung als Sub-CA unter einer bestehenden Unternehmens-Root-CA (z. B. Microsoft AD CS via CSR). Bietet einen **RFC-8555-konformen internen ACME-Server** mit FQDN-/IP-gebundenen **EAB-Policies** (auch ohne Port 80 nutzbar) sowie einen **CRL- & OCSP-Dienst** (DER, PEM, JSON/CSV) inkl. automatischem Push via SFTP/SCP, S3/Blob, Webhook/REST, SMB und **Active Directory LDAP-CDP**.
3. **Hybride Deployment-Engine & Site-Relay für Kundennetze:** Verteilt Zertifikate wahlweise **agentless** (REST-API / SSH / WinRM-JEA) oder über den schlanken **`autocert-agent`** (Windows & Linux). Der Agent schützt Tier-0-Systeme (Windows DCs, Exchange, NPS, RDS) vor zentral gespeicherten Admin-Zugangsdaten und fungiert in entfernten Mandantennetzen ohne VPN gleichzeitig als **Site-Relay** für lokale Appliances (FortiGate, FortiMail, FortiPAM, Citrix NetScaler, NGINX/Apache), lokale CRL-Verteilung und lokale TLS-Checks.
4. **Sichere Multi-Tenant-Administration (Web-UI & CLI):** Strikte **Listener-Trennung**, strikte **Mandanten-Isolation** (jeder Zugriff mit `AccessScope`), Authentifizierung lokal (Argon2id + TOTP/WebAuthn MFA), via **Active Directory (LDAPS)** und **Microsoft Entra ID (OIDC)**, geschützt durch IP-Allowlists und Rate-Limiting/Bruteforce-Abwehr.
5. **Live-Validierung, Audit & Monitoring:** Aktiver Port-Scanner (HTTPS, LDAPS, SMTP/STARTTLS, IMAPS, RDP) mit Soll/Ist-Thumbprint-Abgleich, manipulationssicheres Hash-verkettetes Audit-Log, Alarmierung (SMTP/M365, Teams/Webhook, Syslog/CEF, zustandsbasierte PSA-/Ticket-Webhooks) sowie Monitoring-Endpunkte für **PRTG, Checkmk, Zabbix und Prometheus**.

---

## Sicherheits- & Architektur-Kernentscheidungen

> [!IMPORTANT]
> **Strikte Listener-Trennung im Server-Design:**
> AutoCert trennt die Netzwerkschnittstellen physisch auf eigenständige HTTP/HTTPS-Server-Instanzen im Prozess:
> - **Port `8443` (HTTPS):** Ausschliesslich Admin Web-UI & Admin/CLI REST-API (geschützt durch IP-Allowlist, MFA, AD/Entra Auth, Rate-Limiter & Bruteforce-Limiter).
> - **Port `8444` (HTTPS):** Ausschliesslich interner ACME-Server (`/acme/{tenant}/{subca}/directory`, inkl. Public-ACME-Proxy). Kein Admin-Endpunkt ist hier registriert.
> - **Port `8445` (HTTPS, optionales Modul):** Windows CA / AD Auto-Enrollment (MS-XCEP, MS-WSTEP & GPO-Enrollment).
> - **Port `8446` (HTTPS, mTLS Pflicht):** Agent- und Site-Relay-API (`/agent/v1/...`). Jeder Aufruf benötigt ein Client-Zertifikat, das zu einer Mandanten-CA führt, nicht widerrufen und an die Agent-ID im URL-Pfad gebunden ist.
> - **Port `8080` (Plain HTTP, Read-Only):** Ausschliesslich RFC-5280-konforme CRL-Auslieferung (`/crl/{subca}.crl`, `.pem`, `.json`, `.csv`) und OCSP-Responder (`/ocsp/{subca}`), damit Clients beim TLS-Handshake in kein TLS-Henne-Ei-Problem laufen.

Ergänzend gilt für die Schlüsselhaltung:

> [!WARNING]
> **Schlüsselschutz (Envelope Encryption) & Root-CA-Sperre:**
> Alle Mandanten-Geheimnisse, Zertifikats-Keys und Issuing-Sub-CA-Keys werden per zweistufiger **AES-256-GCM Envelope Encryption** (eigener Data Encryption Key `DEK` pro Mandant, umhüllt vom Master-`KEK`) gespeichert. Damit das System nach nächtlichen OS-/Container-Updates ohne manuellen Eingriff wieder anläuft, wird der Master-`KEK` per geschütztem Docker-Secret/Host-Keyfile geladen (*Auto-Unseal*). Private Schlüssel eigener **Root-CAs** werden zusätzlich mit einer separaten Admin-Passphrase (`Argon2id`) verschlüsselt und bleiben im Normalbetrieb **gesperrt (Offline-at-Rest)**.

---

## Systemarchitektur & Datenflüsse

### Gesamtarchitektur (Multi-Tenant, Outbound-Only & Site-Relay)

```mermaid
flowchart TB
    subgraph Internet["Internet (Nur ausgehend TCP 443)"]
        LE["Öffentliche ACME CAs (Let's Encrypt / ZeroSSL / EAB)"]
        DNS["Öffentliche DNS-APIs & Isolierte CNAME-Challenge-Zone"]
    end

    subgraph CoreVM["Gehärtete Linux-VM (Rootless Docker Compose)"]
        subgraph AutoCertServer["autocert-server (Go Single Binary + Embedded Web-UI)"]
            P8443["Port 8443: Admin Web-UI & CLI-API (IP-Allowlist + Auth/MFA)"]
            P8444["Port 8444: Interner ACME-Server"]
            P8446["Port 8446: Agent- & Site-Relay-API (mTLS)"]
            P8080["Port 8080: Read-Only HTTP CRL & OCSP Responder"]
            Engine["Core Engine: Scheduler, PKI/CA, Crypto-Vault, Scanner, Alerting"]
        end
        PG[("SQLite (eingebettet, Mandanten-Isolation)")]
        Backup["Verschlüsselter Backup-Store (Lokal / S3 / SFTP / SMB)"]
    end

    subgraph DirectLAN["Direktes LAN / VPN (Mandant A)"]
        FG_A["FortiGate / FortiMail / FortiPAM (REST Push)"]
        NS_A["Citrix NetScaler (NITRO Push)"]
        LNX_A["NGINX / Apache (SSH Push oder ACME)"]
        SYN_A["Synology NAS (Interner ACME + EAB)"]
        WIN_A["autocert-agent: Windows DC / Exchange / NPS / RDS"]
        AD_A["Active Directory LDAP-CDP & SMB CRL"]
    end

    subgraph RemoteLAN["Entferntes Kundennetz OHNE VPN / OHNE Inbound-Ports (Mandant B)"]
        RELAY_B["autocert-agent (Site-Relay + Lokaler Installer)"]
        FG_B["Kunden FortiGate / FortiMail / FortiPAM / NetScaler"]
        WIN_B["Kunden Windows DC / Exchange / NPS / RDS"]
        AD_B["Kunden AD LDAP-CDP & Lokaler TLS-Check"]
    end

    Engine -->|"Outbound HTTPS (ACME + DNS-01)"| LE
    Engine -->|"Outbound HTTPS / RFC2136"| DNS
    AutoCertServer --> PG
    Engine --> Backup

    Engine -->|"Direct Push (HTTPS / SSH)"| FG_A
    Engine -->|"Direct Push (NITRO)"| NS_A
    Engine -->|"Direct Push (SSH)"| LNX_A
    Engine -->|"LDAPS / SMB CRL Push"| AD_A
    SYN_A -->|"ACME + EAB"| P8444
    WIN_A -->|"Outbound mTLS Pull"| P8446

    RELAY_B -->|"Outbound HTTPS/mTLS (Port 8446)"| P8446
    RELAY_B -->|"Lokaler REST/SSH Push"| FG_B
    RELAY_B -->|"Lokale Cert-Installation"| WIN_B
    RELAY_B -->|"Lokaler CRL-Push & Port-Scan"| AD_B
```

### Sequenz: Öffentliches Wildcard-Zertifikat via CNAME-Delegation & Site-Relay Rollout

```mermaid
sequenceDiagram
    participant S as AutoCert Scheduler
    participant D as Isolierte DNS-Challenge-Zone
    participant CA as Let's Encrypt (ACME)
    participant R as autocert-agent (Site-Relay Kunde B)
    participant FG as Kunden-FortiGate

    Note over S,D: Kunde hat einmalig CNAME gesetzt: _acme-challenge.kunde.ch -> _acme-challenge.kunde-b.acme-zone.ch
    S->>D: 1. Setze TXT-Record in isolierter Challenge-Zone (HTTPS API)
    S->>CA: 2. Starte DNS-01 Validierung für *.kunde.ch
    CA->>D: 3. Prüft TXT via CNAME-Folge
    CA-->>S: 4. Stellt X.509 Zertifikat + Chain aus
    S->>S: 5. Verschlüsselt Cert + Key mit Mandanten-DEK (AES-256-GCM)
    S->>S: 6. Erstellt signierten Deployment-Job für Mandant B
    R->>S: 7. Holt Job über ausgehende mTLS-Verbindung (Port 8446)
    R->>FG: 8. Installiert Zertifikat lokal via FortiOS REST-API & bindet SSL-VPN/GUI
    R->>FG: 9. Live-TLS-Probe auf Port 443/10443 (Thumbprint-Abgleich)
    R-->>S: 10. Meldet Status OK + Live-Thumbprint ins Hash-Audit-Log
```

---

## Modul- und Verzeichnisstruktur

```text
AutoCert/
├── cmd/
│   ├── autocert-server/        # Hauptserver (Listener, Core Engine, eingebettetes Web-UI)
│   ├── autocert-cli/           # Administratives CLI (lokal & remote per API-Token/OIDC)
│   └── autocert-agent/         # Windows-Service & Linux-Daemon (Pull-Installer + Site-Relay + Auto-Updater)
├── internal/
│   ├── config/                 # Typisierte Konfiguration, Env/Secret-Loader, Validierung
│   ├── crypto/                 # Envelope Encryption (KEK/DEK), Argon2id, Ed25519 Update-Signierung, CSR/X509
│   ├── store/                  # Zustand & Persistenz (SQLite via StateBackend), Mandanten-Scope
│   ├── audit/                  # Manipulationssicheres SHA-256 Hash-Chain Audit-Log & Syslog/CEF Forwarder
│   ├── auth/                   # Lokal + TOTP/WebAuthn, AD (LDAPS), Entra ID (OIDC), RBAC, IP-ACL, Rate-Limiter
│   ├── acmeclient/             # Public ACME Client (Let's Encrypt, ZeroSSL, EAB) + DNS-01 & CNAME-Delegation
│   ├── pki/                    # Interne Root-CA & Sub-CA Engine, Zertifikatsprofile, Seriennummern
│   ├── acmeserver/             # Interner RFC-8555 ACME-Server inkl. FQDN/IP-gebundener EAB-Provisioner
│   ├── revocation/             # CRL-Generator (DER, PEM, JSON, CSV), OCSP-Responder & CRL-Push-Publisher
│   ├── deploy/                 # Einheitliches Deployment-Framework + Queue für Direct-Push & Site-Relay
│   │   └── connectors/         # FortiGate, FortiMail, FortiPAM, NetScaler, NGINX/Apache, WinRM-JEA, Cloud-Hook
│   ├── agent/                  # Agent-Protokoll (mTLS), Windows/Linux Lokal-Installer (DC, Exchange, NPS, RDS, IIS)
│   ├── i18n/                   # Serverseitig übersetzte Meldungen (de/en) + lokalisierbare Fehler
│   ├── monitor/                # Live-TLS/STARTTLS/LDAPS/RDP Scanner, Discovery, Alerting, Ticket-Hooks, PRTG/Prometheus
│   ├── updater/                # Server Backup/Rollback-Helper & Agent Ed25519 Release-Distributor
│   ├── ui/                     # Go embed.FS Wrapper für das kompilierte React/Tailwind Web-UI
│   └── api/                    # Getrennte HTTP-Router je Listener (Admin, ACME, Agent, CRL/OCSP, Windows CA)
├── web/                        # React + TypeScript + Vite + Tailwind UI (DE/EN)
├── deploy/
│   ├── docker/                 # Gehärtete Multi-Stage Distroless/Rootless Dockerfiles & docker-compose.yml
│   └── linux-vm/               # Host-Hardening-Skript (UFW/nftables, unattended-upgrades, AutoCert Update-Timer)
└── docs/                       # Dokumentation (docs/de und docs/en, ins Binary eingebettet)
```

Weiterführende Detaildokumentationen befinden sich im Ordner [`docs/de/`](./):
- [`00-design-interview.md`](./00-design-interview.md) – Protokoll aller Architekturentscheidungen
- [`02-installation-and-hardening.md`](./02-installation-and-hardening.md) – Linux-VM Setup, Docker Compose, Unseal, Auto-Updates & Backups
- [`03-public-certificates-and-dns.md`](./03-public-certificates-and-dns.md) – Public ACME, EAB, DNS-Provider & CNAME-Delegation
- [`04-internal-pki-acme-and-crl.md`](./04-internal-pki-acme-and-crl.md) – Root/Sub-CA, AD CS Integration, Synology/`win-acme` EAB, CRL/OCSP & AD-CDP
- [`05-target-connectors-and-agent.md`](./05-target-connectors-and-agent.md) – Konnektoren (FortiGate, FortiMail, FortiPAM, NetScaler, Exchange, DC, NPS, RDS, NGINX/Apache) & Site-Relay
- [`06-monitoring-and-operations.md`](./06-monitoring-and-operations.md) – Live-TLS-Checks, PRTG/Checkmk/Prometheus, PSA-Tickets & Runbooks
- [`07-sbom-and-components.md`](./07-sbom-and-components.md) – SBOM, Komponenten & Lizenzen
