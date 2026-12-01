# Installation, Security Hardening & PostgreSQL 17

## 1. Zero-Inbound Architecture (4 Isolated Ports)

AutoCert requires **zero inbound firewall ports from the public internet**:

| Port | Protocol | Purpose | Protection |
| :--- | :--- | :--- | :--- |
| **`:8443`** | HTTPS | Admin WebGUI & CLI/REST API | `AUTOCERT_ADMIN_IP_ALLOWLIST`, Argon2id, TOTP MFA |
| **`:8444`** | HTTPS/mTLS | Internal RFC-8555 ACME Server & Agent/Site-Relay | Client mTLS & EAB HMAC-SHA256 |
| **`:8445`** | HTTPS | Modular Windows CA / AD Auto-Enrollment (CEP/CES & GPO) | Global toggle (`HTTP 503` when disabled), WS-Security / mTLS |
| **`:8080`** | HTTP | Read-Only RFC-5280 CRL & RFC-6960 OCSP | Strictly read-only, no admin endpoints |

---

## 2. Quick Start via Docker Compose

1. Configure `.env` (`POSTGRES_PASSWORD`, `AUTOCERT_BASE_DOMAIN`, `AUTOCERT_ADMIN_IP_ALLOWLIST`).
2. Generate the 32-byte Master KEK (`secrets/autocert_master_key`).
3. Start the hardened stack (`distroless/static-debian12:nonroot`, read-only rootfs, `cap_drop: ALL`):
   ```bash
   docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
   ```

---

## 3. Toggleable PostgreSQL 17 Field Encryption (`v=1` ↔ `v=0`)

- **Enabled (`v=1`, AES-256-GCM):** Each tenant gets a dedicated 256-bit DEK wrapped by the Master KEK. Private keys and API tokens are encrypted at rest with AAD binding.
- **Disabled (`v=0`, Plaintext):** Useful for Alpha inspection/debugging. Toggling via UI (*System, Modules & Audit*) losslessly migrates all existing records in PostgreSQL.
