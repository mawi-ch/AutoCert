# 02 – Installation, Linux VM Hardening, Toggleable DB Encryption & Updates

## 1. Recommended Base Platform

For minimal maintenance at maximum security, **AutoCert** runs on a lean **Debian 12 (Bookworm)** or **Ubuntu 24.04 LTS Server Minimal VM** (2 vCPU, 4 GB RAM, 30 GB SSD) with Docker Compose.

- **No Node.js in production:** The **React 19 + TypeScript + Tailwind CSS v4** web UI is compiled statically during the multi-stage image build and embedded into `autocert-server` through Go `embed.FS`.
- **Distroless non-root container:** The server runs as an unprivileged user (`UID 65532`) with a `read_only: true` file system, `cap_drop: [ALL]`, `no-new-privileges: true`, digest-pinned base images, `mem_limit`/`pids_limit` and a built-in `--healthcheck`.
- **TLS & hybrid PQC (Go 1.26):** All HTTPS listeners (`:8443`–`:8446`) negotiate **`X25519MLKEM768`** hybrid post-quantum key exchange by default alongside TLS 1.2/1.3. The agent listener (`:8446`) enforces TLS 1.3.
- **Host hardening:** `deploy/linux-vm/host-hardening.sh` enables `unattended-upgrades`, `ufw` (including scoping `:8446`/`:8080`) and creates `/opt/autocert/secrets` with mode `0700` and the master key inside it with mode `0600`.

---

## 2. Network & Firewall Concept (Zero Inbound Internet Ports)

| Port | Protocol | Service | Protection / Recommended exposure |
| :--- | :--- | :--- | :--- |
| **Outbound `443` / `53`** | HTTPS / DNS | ACME CA & DNS-01 API | Allow outbound to the Internet (**no inbound!**) |
| **Inbound `8443`** | HTTPS (TLS 1.2/1.3) | Admin web UI & admin CLI | **Only** from the admin/jump-host subnet; IP allow-list, Argon2id, TOTP MFA, rate limit |
| **Inbound `8444`** | HTTPS | Internal ACME server (incl. public ACME proxy) | Internal server network; EAB HMAC-SHA256 |
| **Inbound `8445`** | HTTPS | Optional: Windows CA / AD auto-enrollment (CEP/CES & GPO) | Module switch (`HTTP 503` when disabled) |
| **Inbound `8446`** | HTTPS + **mandatory mTLS** | `autocert-agent` & site relay (`/agent/v1/...`) | Client certificate of a tenant CA, bound to the agent ID; outbound from the agent or site relay in the other network |
| **Inbound `8080`** | Plain HTTP (read-only) | RFC 5280 CRL (`.crl`, `.pem`, `.json`, `.csv`) & OCSP | All internal clients for revocation checking |

Each listener has its own CIDR allow-list under **System** (default: RFC 1918 + loopback). In addition, a rate limiter (setting *Rate limit RPS*) throttles requests per source address and listener (`HTTP 429`).

**Changing ports:** ports changed under *System › Access* are saved but only bound after the server **restarts**. Until then Today, System and the firewall matrix show a hint; the matrix lists the new port with the status "After restart". In Docker, the port mapping in `docker-compose.yml` also decides what is reachable from outside – add the new port there as well. Allow-lists and the rate limit take effect immediately.

---

## 3. Quick Start with Docker Compose

1. Create `.env` from `.env.example` (`AUTOCERT_BASE_DOMAIN`, `AUTOCERT_ADMIN_IP_ALLOWLIST`). Data is stored in an embedded SQLite database in the `autocert_data` volume (`autocert_autocert_data` for `docker` outside Compose).
2. Generate the 32-byte master KEK: `openssl rand -hex 32 > secrets/autocert_master_key && chmod 600 secrets/autocert_master_key`.
3. Start the hardened stack (`distroless/static-debian12:nonroot`, read-only root file system, `cap_drop: ALL`):
   ```bash
   docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
   ```
4. On first start a super admin is created (`AUTOCERT_BOOTSTRAP_ADMIN_*`) and must change the password on first login. If no password is set, a one-time password is written to `<data dir>/initial-admin-password.txt` (0600, deleted after the first change) – **change it immediately; TOTP MFA is recommended** (`AUTOCERT_REQUIRE_ADMIN_MFA=true` enforces it for administrators).
5. **Basic setup on the "Today" page:** server address (the DNS name clients resolve – it replaces `localhost` in ACME, EAB and CRL URLs), public CRL/OCSP base URL and modules (internal PKI, public ACME). A new server address takes effect after a restart; the self-generated TLS certificate is then recreated for the new name (your own certificates are left alone). A module can only be switched off while no valid (unexpired, unrevoked) certificates from that source exist.

---

## 4. Toggleable Field Encryption

AutoCert stores all data transactionally in embedded SQLite and supports two selectable storage modes for secrets (private keys, tenant DEKs, DNS/appliance API tokens):

1. **Enabled (`AUTOCERT_DB_ENCRYPTION_ENABLED=true`, default `v=1`):**
   - Two-tier **AES-256-GCM envelope encryption** (a dedicated `DEK` per tenant, protected by the master `KEK` in `/run/secrets/autocert_master_key`, bound via GCM `AAD`; domain-separated subkeys are derived via **HKDF-SHA256**). When enabled, `EnvelopeVault` rejects unencrypted `v=0` blobs.
2. **Disabled (`AUTOCERT_DB_ENCRYPTION_ENABLED=false`, mode `v=0`):**
   - Secrets are stored readable in plaintext in the database (e.g. for debugging, alpha tests or environments that already use full storage/VM encryption). *Note: local user passwords are always hashed with `Argon2id` in every mode.*
3. **Lossless live migration in the web UI:**
   - A `GlobalSuperAdmin` can switch between `ON (AES-256-GCM)` and `OFF (plaintext)` at any time under **System → Database & Encryption**. Switching off requires explicit confirmation (type `KLARTEXT`). AutoCert converts all existing records atomically and logs the operation in the SHA-256 audit log.

---

## 5. Low-Maintenance Auto-Updates & Encrypted Backups

1. **OS security updates:** `deploy/linux-vm/host-hardening.sh` enables `unattended-upgrades` and `ufw`.
2. **Container updates with rollback guarantee:** `deploy/linux-vm/autocert-update.sh` automatically takes an AES-256-encrypted backup before each update and rolls back to the previous container image immediately if the `/healthz` check fails.
3. **Agent updates:** An `autocert-agent` installs an update only if the **SHA-256 digest** and the **Ed25519 signature** match and the new program passes its `--self-test`. The server distributes the signed programs of its own version – manually or in the tenant's maintenance window (chapter 5, section 2). Without internet, import them under *Administration › System › Security & backup*.
4. **Scheduled backups:** `AUTOCERT_BACKUP_SCHEDULE_HOURS` / `AUTOCERT_BACKUP_RETENTION_DAYS` control interval and retention. Backups are always AES-256-GCM encrypted (independent of field encryption), verified after writing; failures are logged and audited. They contain the state and the certificate timelines (`cert_events`). Check or extract offline: `autocert-cli backup-verify <file.enc>` / `backup-extract <file.enc> <out.json>` (master key from `AUTOCERT_MASTER_KEY_FILE`).
5. **Agent reload commands:** the agent only runs allow-listed reload commands (`systemctl reload/restart <unit>`, `nginx -s reload`, …); further exact commands via `AUTOCERT_AGENT_ALLOWED_RELOAD` (`;`-separated) on the agent.
6. **Download a backup** (*System › Security*, superadmins only, after re-entering their password): one file `autocert-backup-<time>.acbk` (format v4) with state, audit chain and master key, encrypted with its own password (at least 12 characters, Argon2id + AES-256-GCM; KDF parameters are bound into GCM AAD). **Without this password the backup is worthless** – nobody can reset it. A scheduled export via SFTP/SCP is planned as a later extension.
7. **Rotate the master KEK (offline):** With the server stopped, `autocert-cli rotate-kek` generates a new master KEK, re-wraps all tenant DEKs and global secrets, re-signs the audit HMAC chain, and keeps a `0600` backup of the old key file.
8. **Restore** – offline and only into an empty data directory; the command never overwrites existing data or an existing master key:
   - Native: stop the service, move the data directory and master key file aside, then `autocert-cli backup-restore autocert-backup.acbk <data-dir>`. The password is read from `AUTOCERT_BACKUP_PASSWORD_FILE` or stdin, the master key is written to `AUTOCERT_MASTER_KEY_FILE`.
   - Docker Compose (the CLI ships in the server image):
   ```bash
   C="docker compose -f deploy/docker/docker-compose.yml --env-file .env"
   $C stop autocert-server
   # move the old data aside inside the volume (nothing is deleted)
   docker run --rm -v autocert_autocert_data:/data busybox sh -c 'mkdir /data/pre-restore && mv /data/autocert.db* /data/autocert_state.json /data/pre-restore/'
   # restore; the master key is written into the volume first
   $C run --rm --no-deps --entrypoint /usr/local/bin/autocert-cli -e AUTOCERT_MASTER_KEY_FILE=/data/restored-master.key \
     -v "$PWD/autocert-backup.acbk:/restore/backup.acbk:ro" autocert-server backup-restore /restore/backup.acbk /data
   # take the master key over as the secret, keep the old one
   mv secrets/autocert_master_key secrets/autocert_master_key.pre-restore
   docker run --rm -v autocert_autocert_data:/data busybox sh -c 'cat /data/restored-master.key && rm /data/restored-master.key' > secrets/autocert_master_key
   chmod 600 secrets/autocert_master_key
   $C up -d autocert-server
   ```
   Sign-in, CAs, certificates and the audit chain then match the state of the backup.

---

## 6. Native Operation without Docker (Pure-Go SQLite on Linux & Windows)

For single-server deployments AutoCert needs **no Docker and no external database server**. AutoCert uses an embedded **pure-Go SQLite database (WAL mode)** at `data/autocert.db` (override via `AUTOCERT_SQLITE_PATH`) and loads a `.env` file from the working or binary directory.

### Linux (systemd service)
1. Copy the binary (`autocert-server`) and `deploy/systemd/autocert.service` to `/opt/autocert/`.
2. Create a service user and harden directory permissions:
   `sudo useradd -r -s /usr/sbin/nologin autocert && sudo chown -R autocert:autocert /opt/autocert`
3. Place `.env` in `/opt/autocert/.env`.
4. Enable the service:
   `sudo cp deploy/systemd/autocert.service /etc/systemd/system/ && sudo systemctl enable --now autocert`

### Windows Server (native Windows service)
0. Get the binaries: build them with `make dist-windows` (needs Docker and `make`, i.e. Linux, macOS or WSL; result in `dist/` with `SHA256SUMS.txt`) or take them from the GitHub release of a version tag (built by `.github/workflows/release.yml`; unsigned without a signing certificate – verify the checksum; Windows SmartScreen will warn).
   - **Signing (optional):** `make dist-windows SIGN_PFX=codesign.pfx SIGN_PASS_FILE=codesign.pass` signs with Authenticode (osslsigncode in a container); add `SIGN_TIMESTAMP_URL=http://timestamp.digicert.com` for an RFC 3161 timestamp (the signature then stays valid after the certificate expires). In the release workflow use the secrets `WINDOWS_SIGN_PFX_B64` (PFX, base64) and `WINDOWS_SIGN_PASSWORD` and the variable `SIGN_TIMESTAMP_URL`. A certificate from the internal CA (profile "Code Signing") only helps on machines that trust its root (e.g. distributed via GPO); SmartScreen reputation requires a public OV/EV code signing certificate.
1. Put `autocert-server.exe` (rename the release file `autocert-server-windows-amd64.exe` to this) and `.env` into a protected folder (e.g. `C:\Program Files\AutoCert\`).
2. Install and start as administrator:
   - `autocert-server.exe --service install`
   - `sc start AutoCert`
   *(Uninstall: `sc stop AutoCert` and `autocert-server.exe --service uninstall`)*
3. Open the Windows firewall for the required ports (`:8443` admin, `:8444` ACME, `:8446` agent, `:8080` CRL/OCSP, optional `:8445` Win-CA).

---

## 7. Sign-in with Active Directory (LDAPS) and Microsoft Entra ID

Accounts are created **in advance** under *Users & RBAC*: source "Active Directory" or "Microsoft Entra ID", user name = UPN (e.g. `max@company.com`), role as for local accounts. AutoCert stores no password for these accounts. Automatic mapping from AD/Entra groups does not exist yet.

- **Active Directory:** enter the domain controller (`dc.company.local:636`) and the domain suffix under *SSO*. Sign-in checks user name and password with an LDAPS bind (TLS ≥ 1.2) against this DC; without `@` the suffix is added. Brute-force protection and local TOTP MFA still apply.
- **Microsoft Entra ID:** create an app registration (web) in Entra with the redirect URI `https://<autocert>:8443/api/v1/auth/entra/callback`, optionally a client secret. Under *SSO* enter the tenant ID (GUID, not `common`), client ID, secret and the same redirect URL. The sign-in page then shows "Sign in with Microsoft". AutoCert uses authorization code + PKCE, verifies the ID token (signature via the tenant's JWKS, issuer, audience, tenant, validity, nonce) and hands over the session with a one-time code – the token never appears in the URL. Entra provides MFA (Conditional Access).

**Checklist for the first test:**
1. AD: *SSO › Connection test* with a test account – must report "bind successful".
2. Create an AD account with its UPN, sign out, sign in with the short name and the domain password; a wrong password must be rejected.
3. Entra: create an account with its UPN, "Sign in with Microsoft", after returning you are signed in.
4. Entra with a Microsoft account that has no AutoCert user: the sign-in page reports the error, the audit log contains `auth.login_failed`.
