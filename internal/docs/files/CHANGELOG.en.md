# Changelog

All notable changes to **AutoCert** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/) (currently **Alpha `< 1.0`**).

---

## [0.9.0-alpha] – 2026-12-01

### Added
- **External Agents in Firewall Matrix & Diagram (`handlers_firewall.go`, `FirewallMatrixView.tsx`):** Registered agents and site-relays are displayed in the graphical SVG zone diagram and firewall rule table (`Outbound → :8444/TCP HTTPS/mTLS`).
- **Acknowledgeable Firewall Change Notice (`App.tsx`):** Persistent `! Review` badge on the *Firewall Rules & Map* menu item and top-bar notice banner requiring explicit acknowledgment after network-relevant changes.
- **Graphical Agent Explanation (`TargetsAndAgentsView.tsx`):** Visual SVG architecture card explaining *Local Agent (`agent_local`)* vs. *Site-Relay (`site_relay`)* modes.
- **Full Bilingual DE/EN Architecture (`web/src/locales/`, `docs/en/`, `CHANGELOG.en.md`, `GET /api/v1/system/docs?lang=...`):** Scalable dictionary-based translations across all UI views, manuals (numbered 1–6), and changelogs.

### Changed
- **Self-Explanatory Menu Names & Neutral DNS-01 Naming:** Renamed menus for clarity (*Public SSL & DNS-01*, *Internal CA & Certs*, *Cert Vault (.pfx) & CRL*, *Server Rollout & Agents*, *Firewall Rules & Map*), replaced personal sample domains with `example.com`, and added XCA / OpenSSL / AD CS offline Root-CA & CNAME delegation guides.

---

## [0.8.3-alpha] – 2026-12-01
### Fixed
- Consistent DE/EN localization across primary WebGUI tabs and views.

## [0.8.2-alpha] – 2026-12-01
### Added & Fixed
- Dynamic sidebar version display, persistent `DE`/`EN` language preference in `localStorage`, and automatic firewall notice banner.

## [0.8.1-alpha] – 2026-12-01
### Fixed
- Persistent Light/Dark mode across browser refreshes, formatted Markdown renderer in Help & Changelog modal, and removal of internal planning docs from the help menu.

## [0.8.0-alpha] – 2026-12-01
### Added
- **Modular Windows CA / AD Auto-Enrollment on isolated 4th listener (`:8445` HTTPS)** with global on/off toggle (`AUTOCERT_WINCA_ENABLED` & `POST /api/v1/system/modules`).
- Native **Microsoft CEP/CES (`MS-XCEP` / `MS-WSTEP`)** SOAP endpoints, **KB5014754 Strong SID Mapping (`1.3.6.1.4.1.311.25.2`)**, and 1-click **`Deploy-AutoCertGPO.ps1`** generator.

## [0.7.0-alpha] – 2026-12-01
### Added
- Graphical Firewall Matrix (`GET /api/v1/network/firewall-rules`) with CSV export, embedded Help & Changelog modal, and grouped sidebar navigation.

## [0.6.0-alpha] – 2026-12-01
### Added
- Persistent TLS endpoint monitoring, incident history, alert channels (Microsoft Teams Adaptive Cards, PSA Webhook, SMTP), and AD LDAPS / Entra ID OIDC UI.

## [0.5.0-alpha] – 2026-12-01
### Added
- Guided 14-connector target wizard (FortiGate, FortiMail, FortiPAM, Citrix NetScaler, NGINX/Apache, Windows DC/Exchange/NPS/RDS/IIS, Linux) and 1-click agent onboarding with `.exe` / Linux binary downloads.

## [0.4.0-alpha] – 2026-12-01
### Added
- PKCS#12 (`.pfx`) audited export/import, external Sub-CA CSR activation, 5 CRL publishers UI, documentation, and CycloneDX 1.5 SBOM.

## [0.3.0-alpha] – 2026-12-01
### Added
- Native DNS-01 drivers (Infomaniak, Exoscale, Cloudflare, Azure, Hetzner, IONOS, netcup, RFC 2136 TSIG), guided CNAME delegation templates, and public ACME accounts.

## [0.2.0-alpha] – 2026-12-01
### Added
- React 19 + Tailwind CSS v4 embedded WebGUI, PostgreSQL 17 persistence with toggleable AES-256-GCM field encryption (`v=1` / `v=0`), password change, and offline TOTP MFA QR setup.

## [0.1.0-alpha] – 2026-12-01
### Added
- Initial multi-tenant core architecture, 3-port listener isolation, Argon2id + Envelope Vault, SHA-256 hash-chained audit log, and hardened Docker stack.
