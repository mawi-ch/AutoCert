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


---

## 5. Native Deployment Without Docker (Pure-Go SQLite on Linux & Windows)

For single-server deployments, AutoCert requires **no Docker and no external database server**. When `AUTOCERT_DATABASE_URL` is unset, AutoCert automatically uses an embedded **Pure-Go SQLite database (WAL mode)** at `data/autocert.db` (override via `AUTOCERT_SQLITE_PATH`) and automatically loads a `.env` file from the working directory or next to the binary.

### Linux (systemd Service)
1. Copy `autocert-server` and `deploy/systemd/autocert.service` to `/opt/autocert/`.
2. Create a dedicated service account and harden directory permissions:
   `sudo useradd -r -s /usr/sbin/nologin autocert && sudo chown -R autocert:autocert /opt/autocert`
3. Place `.env` in `/opt/autocert/.env` (leave `AUTOCERT_DATABASE_URL` empty for SQLite).
4. Enable and start the unit:
   `sudo cp deploy/systemd/autocert.service /etc/systemd/system/ && sudo systemctl enable --now autocert`

### Windows Server (Native Windows Service)
1. Place `autocert-server.exe` and `.env` into a protected folder (e.g. `C:\Program Files\AutoCert\`, leaving `AUTOCERT_DATABASE_URL` empty for SQLite).
2. Open an elevated Administrator terminal and install/start the service:
   - `autocert-server.exe --service install`
   - `sc start AutoCert`
   *(To remove: `sc stop AutoCert` and `autocert-server.exe --service uninstall`)*
3. Open Windows Firewall inbound rules for the required ports (`:8443` Admin, `:8444` ACME/Agent, `:8080` CRL/OCSP, optional `:8445` Win-CA).
