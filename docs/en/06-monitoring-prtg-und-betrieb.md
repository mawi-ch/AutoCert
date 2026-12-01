# Monitoring (PRTG / Prometheus), Alerts & Operations

## 1. Live TLS & STARTTLS Validation

AutoCert actively probes live network ports (`HTTPS`, `LDAPS 636`, `SMTP+STARTTLS 25/587`, `IMAPS 993`, `RDP TLS 3389`) and verifies the delivered SHA-256 thumbprint and remaining validity days.

---

## 2. Alert Channels & PRTG / Prometheus

- **PRTG (`REST Custom v2`):** `GET /api/v1/monitoring/summary` returns ready-to-use PRTG channels (`$.prtg.result`).
- **Prometheus / Checkmk:** `GET /api/v1/metrics`.
- **Deduplicated Incidents & Auto-Resolve:** Supports **Microsoft Teams Adaptive Cards**, **PSA/Ticketing Webhooks** (HMAC-SHA256 signed), and **SMTP**.
- **Identity & SSO:** Supports local Argon2id + TOTP MFA, Active Directory LDAPS (Port 636), and Microsoft Entra ID OIDC (PKCE S256).
