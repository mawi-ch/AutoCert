# AutoCert (`v0.9.13-alpha`)

[Deutsch](./README.de.md) · [English](./README.md)

**Multi-tenant enterprise platform for public & internal certificate lifecycle management (ACME DNS-01 including Swiss DNS templates, own two-tier PKI / sub-CA, CRL/OCSP, `.pfx` vault, agentless push & site-relay agent) – without inbound firewall ports.**

> **Project status:** Active alpha development. All changes are documented in the [**changelog**](./docs/en/changelog.md); the bill of materials is available as a CycloneDX 1.5 SBOM at [**SBOM.cdx.json**](./SBOM.cdx.json).

> [!WARNING]
> **Alpha software – many functions have not been tested.** Many connectors, DNS providers and integrations have not yet been tested against real systems. Try AutoCert in a test environment first and keep backups of your certificates and keys. Use is at your own risk – see the [disclaimer](#disclaimer).

---

## Highlights & Core Features

- **Zero inbound firewall ports from the Internet:** Public single-FQDN and wildcard certificates (`*.company.ch`) from **Let's Encrypt** (staging & prod), **ZeroSSL**, **Google Trust Services** or commercial CAs (**SwissSign, Sectigo, DigiCert via ACME + EAB**) are obtained purely outbound using **DNS-01**.
- **Swiss (CH) & DACH DNS-01 templates:** Built in: Windows/BIND RFC 2136 (TSIG), Windows DNS through the agent and webhooks. As signed **extension modules** from the official catalog (updated separately from AutoCert, untested): Infomaniak, hosttech, Exoscale, Cloudflare, Azure DNS, Hetzner, IONOS, netcup, PowerDNS, Infoblox, deSEC, DigitalOcean, Route 53, GoDaddy, Gandi, Porkbun. Guided **CNAME delegation templates** with a live DNS checker for Hostpoint, cyon, Metanet, Hoststar and Swisscom/SWITCH – AutoCert needs no write access to production main DNS zones.
- **Integrated two-tier enterprise PKI, vault & revocation lists:** Own root CA (locked *offline at rest* by an Argon2id passphrase) + issuing sub-CAs – or a sub-CA under Microsoft AD CS / an offline root via CSR. Certificate vault with audited PKCS#12/PEM export, import, an **RFC 8555 internal ACME server** with EAB policies, **CRL & OCSP** including five push publishers (AD LDAP CDP, SMB, SFTP/SCP, S3/Blob, REST webhook).
- **All on-prem targets & site relay for other networks:** Agentless push – built in via SSH (NGINX/Apache, HAProxy), WinRM and webhook; vendor APIs as signed extension modules from the official catalog (untested: FortiGate, FortiMail, FortiPAM, NetScaler, Palo Alto, Sophos, Kemp, F5, Synology, Proxmox, vCenter, Azure Key Vault, OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes, HashiCorp Vault and more) – and the **mTLS-secured `autocert-agent`** (Windows & Linux) for DCs, Exchange, NPS, RDS, IIS plus a site relay for other networks (segments, branch offices, partner or customer networks), even without VPN.
- **Security:** Argon2id + TOTP MFA with recovery codes and password policy, Active Directory (LDAPS) & Entra ID (OIDC), revocable sessions (idle timeout, `token_version`), granular RBAC (including a separate permission for private key export), rate limiting and brute-force protection, per-listener IP allow-list, **SHA-256 hash-chained audit log with HMAC**, sealed secrets (AES-256-GCM envelope encryption, toggleable).
- **Operations:** React 19/Tailwind web UI (German/English, dark/light) embedded into the Go binary via `embed.FS`, embedded SQLite (no external database server, also without Docker), monitoring for PRTG / Checkmk / Prometheus and PSA tickets.

### Listeners

| Port | Purpose |
| :--- | :--- |
| `8443` | Admin web UI & REST API (HTTPS) |
| `8444` | Internal ACME server (HTTPS) |
| `8445` | Optional: Windows CA / AD auto-enrollment (HTTPS) |
| `8446` | Agent & site relay (HTTPS, **mTLS mandatory**) |
| `8080` | CRL & OCSP, read-only (HTTP) |

---

## Quick Start (Docker Compose)

```bash
git clone git@github.com:mawi-ch/AutoCert.git
cd AutoCert

mkdir -p secrets data backups
openssl rand -hex 32 > secrets/autocert_master_key
chmod 600 secrets/autocert_master_key
cp .env.example .env            # adjust

docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
```

A super admin is created on first start. If `AUTOCERT_BOOTSTRAP_ADMIN_PASSWORD` is empty, a one-time password is written to `data/initial-admin-password.txt` – change it at first login; MFA is recommended. The web UI is then available at `https://localhost:8443`.

Without Docker (SQLite, Linux systemd or Windows service): see [chapter 2](./docs/en/02-installation-and-hardening.md).

---

## Development

```bash
make help        # list all targets
make check       # gofmt, go vet, staticcheck, tests, TypeScript check, i18n check
make build       # build the image (runs the tests during the build)
```

Requirements: Go 1.26, Node 22. Internationalization: see [CONTRIBUTING.md](./CONTRIBUTING.md#internationalization-i18n).

---

## Documentation

The documentation is bilingual under [`docs/de`](./docs/de) and [`docs/en`](./docs/en) (identical file names) and is embedded into the web UI.

| Chapter | Deutsch | English |
| :--- | :--- | :--- |
| 01 Introduction & network map | [de](./docs/de/01-introduction-and-network.md) | [en](./docs/en/01-introduction-and-network.md) |
| 02 Installation, hardening & updates | [de](./docs/de/02-installation-and-hardening.md) | [en](./docs/en/02-installation-and-hardening.md) |
| 03 Public certificates & DNS | [de](./docs/de/03-public-certificates-and-dns.md) | [en](./docs/en/03-public-certificates-and-dns.md) |
| 04 Internal PKI, ACME & CRL | [de](./docs/de/04-internal-pki-acme-and-crl.md) | [en](./docs/en/04-internal-pki-acme-and-crl.md) |
| 05 Connectors, agent & site relay | [de](./docs/de/05-target-connectors-and-agent.md) | [en](./docs/en/05-target-connectors-and-agent.md) |
| 06 Monitoring & operations | [de](./docs/de/06-monitoring-and-operations.md) | [en](./docs/en/06-monitoring-and-operations.md) |
| 07 SBOM & components | [de](./docs/de/07-sbom-and-components.md) | [en](./docs/en/07-sbom-and-components.md) |
| 08 Extension modules | [de](./docs/de/08-extension-modules.md) | [en](./docs/en/08-extension-modules.md) |
| 09 Architecture & security concept | [de](./docs/de/09-architecture.md) | [en](./docs/en/09-architecture.md) |
| Changelog | [de](./docs/de/changelog.md) | [en](./docs/en/changelog.md) |

Background: [planning decisions](./docs/en/design-decisions.md) ([de](./docs/de/design-decisions.md)) – the original decision log, not part of the manual.

---

## License

Copyright 2026 Marco Widmer. Licensed under the [Apache License, Version 2.0](./LICENSE) – see also [NOTICE](./NOTICE).

## Disclaimer

AutoCert is provided "as is", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose and non-infringement. To the extent permitted by applicable law, the author accepts **no liability** for any damage or loss arising from or in connection with the use of this software – in particular for expired, wrongly issued or revoked certificates, service outages, data loss, security incidents or exposed keys.

AutoCert is alpha software and many of its functions have not been tested. You are responsible for checking whether it is suitable for your environment, for testing it before production use and for keeping backups.
