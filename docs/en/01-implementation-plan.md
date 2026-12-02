# AutoCert – Architecture & Implementation Plan

## Goal

**AutoCert** is a standalone, multi-tenant, modular and hardened enterprise platform for fully automated lifecycle management of public and internal X.509 certificates – entirely **without inbound firewall rules from the Internet**.

It combines five core areas in one low-maintenance architecture:
1. **Public ACME manager (outbound only):** Obtains FQDN and wildcard certificates from Let's Encrypt, ZeroSSL, Google Trust Services or commercial enterprise CAs (via ACME + EAB) exclusively over outbound connections using the **DNS-01 challenge** (including secure **CNAME delegation** to isolated challenge zones).
2. **Internal enterprise PKI & internal ACME server:** Integrated two-tier PKI (own root CA with offline/passphrase lock + issuing sub-CAs) and support as a sub-CA under an existing corporate root CA (e.g. Microsoft AD CS via CSR). Provides an **RFC 8555-compliant internal ACME server** with FQDN/IP-bound **EAB policies** (usable without port 80) and a **CRL & OCSP service** (DER, PEM, JSON/CSV) with automatic push via SFTP/SCP, S3/Blob, webhook/REST, SMB and **Active Directory LDAP CDP**.
3. **Hybrid deployment engine & site relay for customer networks:** Distributes certificates either **agentless** (REST API / SSH / WinRM-JEA) or through the lean **`autocert-agent`** (Windows & Linux). The agent protects tier-0 systems (Windows DCs, Exchange, NPS, RDS) from centrally stored admin credentials and, in remote tenant networks without VPN, doubles as a **site relay** for local appliances (FortiGate, FortiMail, FortiPAM, Citrix NetScaler, NGINX/Apache), local CRL distribution and local TLS checks.
4. **Secure multi-tenant administration (web UI & CLI):** Strict **listener separation**, PostgreSQL **row-level security (RLS)** per tenant, authentication locally (Argon2id + TOTP MFA), via **Active Directory (LDAPS)** and **Microsoft Entra ID (OIDC)**, protected by IP allow-lists, rate limiting and brute-force defence.
5. **Live validation, audit & monitoring:** Active port scanner (HTTPS, LDAPS, SMTP/STARTTLS, IMAPS, RDP) with expected/actual thumbprint comparison, tamper-evident hash-chained audit log, alerting (SMTP/M365, Teams/webhook, syslog/CEF, state-based PSA/ticket webhooks) and monitoring endpoints for **PRTG, Checkmk, Zabbix and Prometheus**.

---

## Core Security & Architecture Decisions

> [!IMPORTANT]
> **Strict listener separation in the server design:**
> AutoCert physically separates the network interfaces into independent HTTP/HTTPS server instances inside the process:
> - **Port `8443` (HTTPS):** Admin web UI & admin/CLI REST API only (protected by IP allow-list, MFA, AD/Entra auth, rate limiter & brute-force limiter).
> - **Port `8444` (HTTPS):** Internal ACME server only (`/acme/{tenant}/{subca}/directory`, plus the public ACME proxy). No admin endpoint is registered here.
> - **Port `8445` (HTTPS, optional module):** Windows CA / AD auto-enrollment (MS-XCEP, MS-WSTEP & GPO enrollment).
> - **Port `8446` (HTTPS, mTLS required):** Agent & site-relay API (`/agent/v1/...`). Every call needs a client certificate that chains to a tenant CA, is not revoked and is bound to the agent ID in the URL.
> - **Port `8080` (plain HTTP, read-only):** RFC 5280 CRL delivery (`/crl/{subca}.crl`, `.pem`, `.json`, `.csv`) and OCSP responder (`/ocsp/{subca}`), so that clients never run into a TLS chicken-and-egg problem during the handshake.

In addition, the following applies to key custody:

> [!WARNING]
> **Key protection (envelope encryption) & root CA lock:**
> All tenant secrets, certificate keys and issuing sub-CA keys are stored with two-tier **AES-256-GCM envelope encryption** (a dedicated data encryption key `DEK` per tenant, wrapped by the master `KEK`). So that the system restarts without manual intervention after nightly OS/container updates, the master `KEK` is loaded from a protected Docker secret / host key file (*auto-unseal*). Private keys of own **root CAs** are additionally encrypted with a separate admin passphrase (`Argon2id`) and stay **locked (offline at rest)** during normal operation.

---

## System Architecture & Data Flows

### Overall Architecture (Multi-Tenant, Outbound-Only & Site Relay)

```mermaid
flowchart TB
    subgraph Internet["Internet (outbound TCP 443 only)"]
        LE["Public ACME CAs (Let's Encrypt / ZeroSSL / EAB)"]
        DNS["Public DNS APIs & isolated CNAME challenge zone"]
    end

    subgraph CoreVM["Hardened Linux VM (rootless Docker Compose)"]
        subgraph AutoCertServer["autocert-server (Go single binary + embedded web UI)"]
            P8443["Port 8443: Admin web UI & CLI API (IP allow-list + auth/MFA)"]
            P8444["Port 8444: Internal ACME server"]
            P8446["Port 8446: Agent & site-relay API (mTLS)"]
            P8080["Port 8080: Read-only HTTP CRL & OCSP responder"]
            Engine["Core engine: scheduler, PKI/CA, crypto vault, scanner, alerting"]
        end
        PG[("PostgreSQL 17 (row-level security per tenant)")]
        Backup["Encrypted backup store (local / S3 / SFTP / SMB)"]
    end

    subgraph DirectLAN["Direct LAN / VPN (tenant A)"]
        FG_A["FortiGate / FortiMail / FortiPAM (REST push)"]
        NS_A["Citrix NetScaler (NITRO push)"]
        LNX_A["NGINX / Apache (SSH push or ACME)"]
        SYN_A["Synology NAS (internal ACME + EAB)"]
        WIN_A["autocert-agent: Windows DC / Exchange / NPS / RDS"]
        AD_A["Active Directory LDAP CDP & SMB CRL"]
    end

    subgraph RemoteLAN["Remote customer network WITHOUT VPN / WITHOUT inbound ports (tenant B)"]
        RELAY_B["autocert-agent (site relay + local installer)"]
        FG_B["Customer FortiGate / FortiMail / FortiPAM / NetScaler"]
        WIN_B["Customer Windows DC / Exchange / NPS / RDS"]
        AD_B["Customer AD LDAP CDP & local TLS check"]
    end

    Engine -->|"Outbound HTTPS (ACME + DNS-01)"| LE
    Engine -->|"Outbound HTTPS / RFC2136"| DNS
    AutoCertServer --> PG
    Engine --> Backup

    Engine -->|"Direct push (HTTPS / SSH)"| FG_A
    Engine -->|"Direct push (NITRO)"| NS_A
    Engine -->|"Direct push (SSH)"| LNX_A
    Engine -->|"LDAPS / SMB CRL push"| AD_A
    SYN_A -->|"ACME + EAB"| P8444
    WIN_A -->|"Outbound mTLS pull"| P8446

    RELAY_B -->|"Outbound HTTPS/mTLS (port 8446)"| P8446
    RELAY_B -->|"Local REST/SSH push"| FG_B
    RELAY_B -->|"Local cert installation"| WIN_B
    RELAY_B -->|"Local CRL push & port scan"| AD_B
```

### Sequence: Public Wildcard Certificate via CNAME Delegation & Site-Relay Rollout

```mermaid
sequenceDiagram
    participant S as AutoCert scheduler
    participant D as Isolated DNS challenge zone
    participant CA as Let's Encrypt (ACME)
    participant R as autocert-agent (site relay, customer B)
    participant FG as Customer FortiGate

    Note over S,D: Customer set the CNAME once: _acme-challenge.customer.ch -> _acme-challenge.customer-b.acme-zone.ch
    S->>D: 1. Set TXT record in the isolated challenge zone (HTTPS API)
    S->>CA: 2. Start DNS-01 validation for *.customer.ch
    CA->>D: 3. Checks TXT by following the CNAME
    CA-->>S: 4. Issues X.509 certificate + chain
    S->>S: 5. Encrypts cert + key with the tenant DEK (AES-256-GCM)
    S->>S: 6. Creates a deployment job for tenant B
    R->>S: 7. Fetches the job over the outbound mTLS connection (port 8446)
    R->>FG: 8. Installs the certificate locally via FortiOS REST API & binds SSL-VPN/GUI
    R->>FG: 9. Live TLS probe on port 443/10443 (thumbprint comparison)
    R-->>S: 10. Reports status OK + live thumbprint into the hash-chained audit log
```

---

## Module & Directory Structure

```text
AutoCert/
├── cmd/
│   ├── autocert-server/        # Main server (listeners, core engine, embedded web UI)
│   ├── autocert-cli/           # Administrative CLI (local & remote via API token/OIDC)
│   └── autocert-agent/         # Windows service & Linux daemon (pull installer + site relay + auto-updater)
├── internal/
│   ├── config/                 # Typed configuration, env/secret loader, validation
│   ├── crypto/                 # Envelope encryption (KEK/DEK), Argon2id, Ed25519 update signing, CSR/X509
│   ├── store/                  # PostgreSQL 17 / SQLite adapter, migrations, tenant RLS transaction wrapper
│   ├── audit/                  # Tamper-evident SHA-256 hash-chain audit log & syslog/CEF forwarder
│   ├── auth/                   # Local + TOTP, AD (LDAPS), Entra ID (OIDC), RBAC, IP ACL, rate limiter, sessions
│   ├── acmeclient/             # Public ACME client (Let's Encrypt, ZeroSSL, EAB) + DNS-01 & CNAME delegation
│   ├── pki/                    # Internal root CA & sub-CA engine, certificate profiles, serial numbers
│   ├── acmeserver/             # Internal RFC 8555 ACME server incl. FQDN/IP-bound EAB provisioner, CEP/CES
│   ├── revocation/             # CRL generator (DER, PEM, JSON, CSV), OCSP responder & CRL push publishers
│   ├── deploy/                 # Unified deployment framework + queue for direct push & site relay
│   │   └── connectors/         # FortiGate, FortiMail, FortiPAM, NetScaler, NGINX/Apache, WinRM-JEA, cloud hook, ...
│   ├── agent/                  # Local installers for Windows/Linux (DC, Exchange, NPS, RDS, IIS)
│   ├── i18n/                   # Server-side translated messages (de/en) + localizable errors
│   ├── monitor/                # Live TLS/STARTTLS/LDAPS/RDP scanner, alerting, ticket hooks, PRTG/Prometheus
│   ├── scheduler/              # Background jobs: renewals, CRL refresh, probes, backups
│   ├── updater/                # Server backup/rollback helper & agent Ed25519 release distributor
│   ├── ui/                     # Go embed.FS wrapper for the compiled React/Tailwind web UI
│   └── api/                    # Separate HTTP routers per listener (admin, ACME, agent, CRL/OCSP, Windows CA)
├── web/                        # React + TypeScript + Vite + Tailwind UI (DE/EN)
├── deploy/
│   ├── docker/                 # Hardened multi-stage distroless/rootless Dockerfile & docker-compose.yml
│   ├── systemd/                # systemd unit for native Linux operation
│   └── linux-vm/               # Host hardening script (UFW/nftables, unattended-upgrades, AutoCert update timer)
└── docs/                       # Documentation (docs/de and docs/en, embedded into the binary)
```

Further detailed documentation lives in the [`docs/en/`](./) folder:
- [`00-design-interview.md`](./00-design-interview.md) – Log of all architecture decisions
- [`02-installation-and-hardening.md`](./02-installation-and-hardening.md) – Linux VM setup, Docker Compose, unseal, auto-updates & backups
- [`03-public-certificates-and-dns.md`](./03-public-certificates-and-dns.md) – Public ACME, EAB, DNS providers & CNAME delegation
- [`04-internal-pki-acme-and-crl.md`](./04-internal-pki-acme-and-crl.md) – Root/sub-CA, AD CS integration, Synology/`win-acme` EAB, CRL/OCSP & AD CDP
- [`05-target-connectors-and-agent.md`](./05-target-connectors-and-agent.md) – Connectors (FortiGate, FortiMail, FortiPAM, NetScaler, Exchange, DC, NPS, RDS, NGINX/Apache) & site relay
- [`06-monitoring-and-operations.md`](./06-monitoring-and-operations.md) – Live TLS checks, PRTG/Checkmk/Prometheus, PSA tickets & runbooks
- [`07-sbom-and-components.md`](./07-sbom-and-components.md) – SBOM, components & licenses
