# AutoCert – Architecture & Design Interview (Decision Log)

This document records all architecture, security and design decisions made during the planning phase (`/grill-me` & `/plan`) for **AutoCert**.

> **Note:** This log is background and not part of the manual. It reflects the decisions as taken at the time; since then the listener model has grown from three to five listeners (separate agent listener `:8446` and optional Windows CA listener `:8445`). See [chapter 9](./09-architecture.md) for the current architecture.

---

## Starting Point & Target Picture

The goal is a cleanly structured, secure, modular, multi-tenant and thoroughly documented in-house solution for automated certificate management (public & internal):
- **No inbound firewall ports** from the Internet required.
- **Public certificates** (single FQDNs & wildcards) via Let's Encrypt, ZeroSSL or paid ACME CAs (EAB).
- **Internal PKI** (own root CA / issuing sub-CA or attachment to an existing root CA) including an internal **ACME server** (for Synology, Windows, Linux, etc.) and **revocation lists (CRL/OCSP)** locally and via automatic push to third-party systems.
- **Broad target support:** Microsoft Exchange, FortiGate, FortiPAM, FortiMail, Windows domain controllers (LDAPS/KDC), Windows NPS (RADIUS/802.1X), Microsoft RDS / terminal servers, IIS, Apache, NGINX, Citrix NetScaler, Synology and cloud interfaces.
- **Minimal maintenance** thanks to a hardened container base, auto-updates and signed agent updates.
- **Administration** through a modern web UI and CLI with local sign-in (MFA), Active Directory (LDAPS) and Microsoft Entra ID (OIDC), IP allow-listing and brute-force protection.
- **Monitoring & audit:** tamper-evident logging, active validation of certificate lifetimes on the targets and multi-channel alerting including ticket/monitoring integration.

---

## Log of the 12 Architecture Decisions

### 1. Execution Platform & Technology Base
- **Question:** Which execution platform and technology base do you prefer for AutoCert?
- **Decision:** **Hardened Docker Compose / Podman setup on a lean Linux VM (Go backend + modern web UI, optionally usable as a native binary).**
- **Rationale:** Go provides first-class native cryptography, X.509, PKI and ACME libraries without fragile OpenSSL shell wrappers, compiles to memory-safe single binaries (server, CLI, agent for Windows/Linux) and allows distroless/rootless containers with a minimal attack surface.

### 2. Public Certificates without Inbound Firewall Ports (ACME & DNS-01)
- **Question:** How should public certificates be validated and which CA/DNS options do you need?
- **Decision:** **Modular multi-DNS plugin system (Cloudflare, Azure, Route53, Hetzner, Infoblox, PowerDNS, RFC 2136, etc.) INCLUDING secure CNAME delegation to an isolated challenge zone** (plus support for Let's Encrypt, ZeroSSL and commercial ACME CAs via EAB).
- **Rationale:** DNS-01 needs outbound HTTPS/DNS connections only and allows wildcard certificates (`*.domain.tld`). With CNAME delegation (`_acme-challenge.company.ch -> _acme-challenge.acme-auth.company.ch`) AutoCert needs no write access to production primary DNS zones.

### 3. Internal PKI – CA / Sub-CA Architecture & Key Protection
- **Question:** How should the internal CA / sub-CA be built and protected?
- **Decision:** **Support both: own two-tier PKI (root CA with offline/passphrase option + issuing sub-CA) AND attachment as a sub-CA under an existing root CA (e.g. AD CS) via CSR.**
- **Rationale:** Meets enterprise PKI standards (no direct end-entity signing by a root CA) and works on a green field as well as in existing Active Directory PKI environments.

### 4. Revocation Lists (CRL / OCSP) & Distribution to Third-Party Systems
- **Question:** How should revocation lists (CRL/OCSP) be provided and transferred to third-party systems?
- **Decision:** **Complete package: local HTTP CRL server (DER, PEM, JSON/CSV) + OCSP responder + automatic push via SFTP/SCP, S3/Blob, webhook/REST AND direct push into Active Directory (LDAP CRL distribution point) & SMB share.**
- **Rationale:** Ensures RFC 5280-compliant reachability without a TLS deadlock and supplies DMZ/public web servers as well as internal Windows/AD environments fully automatically.

### 5. Internal ACME Server – Authorization & Security
- **Question:** How should internal systems authenticate and validate against AutoCert's own ACME server?
- **Decision:** **ACME server with EAB policies (FQDN & IP binding, optionally challenge-free for systems without port 80) PLUS classic HTTP-01 / DNS-01 / TLS-ALPN-01 with allow/deny lists.**
- **Rationale:** Prevents unauthorized certificate requests for critical infrastructure (e.g. domain controllers) while letting standard ACME clients (Synology DSM, `win-acme`, `certbot`) obtain certificates even without an open port 80.

### 6. Deployment Architecture for Targets (Push vs. Pull Agent)
- **Question:** Which distribution model do you prefer for installing certificates on the targets?
- **Decision:** **Hybrid architecture: agentless push (REST/SSH/WinRM-JEA) for appliances/cloud/Linux PLUS a lean pull agent (`autocert-agent`) for Windows DCs, Exchange, NPS & RDS.**
- **Rationale:** Protects tier-0/tier-1 systems (domain controllers, Exchange) because no domain admin credentials have to be stored on the central certificate server.

### 7. Scope & Staging of the Target Connectors
- **Question:** How should the target connectors be staged and which cloud targets matter?
- **Decision:** **All on-prem connectors (including FortiGate, FortiMail, FortiPAM, Citrix NetScaler, Windows DC, Exchange, Windows NPS, RDS/terminal server, IIS, Apache/NGINX, Synology) are fully included from the start** (complemented by a modular cloud/webhook interface).

### 8. Listener Separation, Authentication & Multi-Tenancy
- **Question:** How should listener separation, authentication and the tenant/role model be designed?
- **Decision:** **Strict three-port listener separation (`8443` admin, `8444` ACME/agent, `8080` CRL/OCSP) + local/AD/Entra authentication with MFA & IP allow-list + full multi-tenancy (several separate customers/organizations).**

### 9. Reaching Separate Customer / Tenant Networks
- **Question:** How does the central AutoCert instance reach the systems of the different tenants?
- **Decision:** **Both: direct access (LAN/VPN) AND an optional site-relay mode through the `autocert-agent` for remote customer networks without inbound firewall ports and without VPN.**
- **Rationale:** A single, outbound-connected `autocert-agent` in the customer network can provision appliances locally (FortiGate, FortiMail, FortiPAM, NetScaler, NGINX), write CRLs into the customer AD and check local TLS endpoints.

### 10. Data Storage, Encryption of Keys at Rest & Restarts
- **Question:** How should the database, keys at rest (secrets/CA keys) and restarts after updates be handled?
- **Decision:** **Embedded SQLite with strict tenant isolation in the repository + AES-256-GCM envelope encryption (auto-unseal for sub-CAs/operation, separate passphrase lock for root CAs) + encrypted auto-backups.**

### 11. Monitoring, Live Certificate Validation, Audit & Alerting
- **Question:** How should monitoring, live validation and alerting be equipped?
- **Decision:** **Complete package: live port validation (HTTPS, LDAPS, SMTP/STARTTLS, IMAPS, RDP including expected/actual thumbprint comparison) + hash-chained audit log + alerts via SMTP/M365, Teams/webhook, syslog/CEF, PRTG/Checkmk/Prometheus API AND state-based ticket creation via webhook/API (PSA integration).**

### 12. Auto-Updates (Server & Agents), Web UI & Documentation
- **Question:** How should auto-updates (server & agents), UI embedding and documentation language be designed?
- **Decision:** **Embedded web UI via `embed.FS` (German/English, no Node.js in production), server update with auto-backup/health-check rollback, Ed25519-signed agent auto-update & complete documentation in German and English.**
