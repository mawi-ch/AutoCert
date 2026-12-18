# 02 – Installation, Linux-VM-Härtung, Schaltbare DB-Verschlüsselung & Updates

## 1. Empfohlene Basis-Plattform

Für minimalen Wartungsaufwand bei maximaler Sicherheit wird **AutoCert** auf einer schlanken **Debian 12 (Bookworm)** oder **Ubuntu 24.04 LTS Server Minimal-VM** (2 vCPU, 4 GB RAM, 30 GB SSD) mit Docker Compose betrieben.

- **Kein Node.js im Produktivbetrieb:** Das **React 19 + TypeScript + Tailwind CSS v4** WebGUI wird beim Multi-Stage-Image-Build statisch kompiliert und via Go `embed.FS` direkt in `autocert-server` eingebettet.
- **Distroless Non-Root Container:** Der Server läuft als unprivilegierter Benutzer (`UID 65532`), mit `read_only: true` Dateisystem, `cap_drop: [ALL]`, `no-new-privileges: true`, gepinnten Basis-Images, `mem_limit`/`pids_limit` sowie integriertem Healthcheck (`--healthcheck`).
- **TLS & Hybrid-PQC (Go 1.26):** Alle HTTPS-Listener (`:8443`–`:8446`) aktivieren standardmässig den hybriden Schlüsselaustausch **`X25519MLKEM768`** neben TLS 1.2/1.3. Der Agent-Listener (`:8446`) erzwingt TLS 1.3.
- **Host-Härtung:** `deploy/linux-vm/host-hardening.sh` aktiviert `unattended-upgrades`, `ufw` (inkl. Begrenzung von `:8446`/`:8080`) und legt `/opt/autocert/secrets` mit Rechten `0700` an, den Master-Schlüssel darin mit `0600`.

---

## 2. Netzwerk- & Firewall-Konzept (Null eingehende Internet-Ports)

| Port | Protokoll | Dienst | Schutz / Empfohlene Freigabe |
| :--- | :--- | :--- | :--- |
| **Ausgehend `443` / `53`** | HTTPS / DNS | ACME CA & DNS-01 API | Ausgehend ins Internet erlauben (**kein Inbound!**) |
| **Eingehend `8443`** | HTTPS (TLS 1.2/1.3) | Admin WebGUI & Admin-CLI | **Nur** aus Admin-/Jump-Host-Subnetz; IP-Allowlist, Argon2id, TOTP-MFA, Rate-Limit |
| **Eingehend `8444`** | HTTPS | Interner ACME-Server (inkl. Public-ACME-Proxy) | Internes Servernetz; EAB HMAC-SHA256 |
| **Eingehend `8445`** | HTTPS | Optional: Windows CA / AD Auto-Enrollment (CEP/CES & GPO) | Modul-Schalter (`HTTP 503` wenn deaktiviert) |
| **Eingehend `8446`** | HTTPS + **mTLS Pflicht** | `autocert-agent` & Site-Relay (`/agent/v1/...`) | Client-Zertifikat einer Mandanten-CA, an die Agent-ID gebunden; ausgehend vom Agent bzw. Site-Relay im anderen Netz |
| **Eingehend `8080`** | Plain HTTP (Read-Only) | RFC-5280 CRL (`.crl`, `.pem`, `.json`, `.csv`) & OCSP | Alle internen Clients zur Sperrlistenprüfung |

Für jeden Listener lässt sich unter **System** eine eigene CIDR-Allowlist hinterlegen (Standard: RFC 1918 + Loopback). Zusätzlich begrenzt ein Rate-Limiter (Einstellung *Rate-Limit RPS*) die Anfragen pro Quelladresse und Listener (`HTTP 429`).

**Ports ändern:** Unter *System › Zugriff* geänderte Ports werden gespeichert, aber erst nach einem **Neustart** des Servers gebunden. Bis dahin zeigen Heute, System und Firewall-Matrix einen Hinweis; die Matrix führt den neuen Port mit dem Status „Nach Neustart“. In Docker bestimmt zusätzlich die Port-Zuordnung in `docker-compose.yml`, was von aussen erreichbar ist – dort den neuen Port ebenfalls eintragen. Allowlists und Rate-Limit wirken dagegen sofort.

---

## 3. Schnellstart mit Docker Compose

1. `.env` aus `.env.example` anlegen (`AUTOCERT_BASE_DOMAIN`, `AUTOCERT_ADMIN_IP_ALLOWLIST`). Die Daten liegen in einer eingebetteten SQLite-Datenbank im Volume `autocert_data` (für `docker` ausserhalb von Compose: `autocert_autocert_data`).
2. 32-Byte-Master-KEK erzeugen: `openssl rand -hex 32 > secrets/autocert_master_key && chmod 600 secrets/autocert_master_key`.
3. Den gehärteten Stack starten (`distroless/static-debian12:nonroot`, read-only Root-Dateisystem, `cap_drop: ALL`):
   ```bash
   docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
   ```
4. Beim ersten Start wird ein Super-Admin angelegt (`AUTOCERT_BOOTSTRAP_ADMIN_*`), der beim ersten Login das Passwort ändern muss. Ist kein Passwort gesetzt, steht ein Einmal-Passwort in `<Datenverzeichnis>/initial-admin-password.txt` (0600, wird nach der ersten Änderung gelöscht) – **sofort ändern; TOTP-MFA wird empfohlen** (`AUTOCERT_REQUIRE_ADMIN_MFA=true` erzwingt sie für Administratoren).
5. **Grundeinrichtung auf der Seite „Heute“:** Server-Adresse (der DNS-Name, den Clients auflösen – er ersetzt `localhost` in ACME-, EAB- und CRL-URLs), öffentliche CRL-/OCSP-Basis-URL und Module (interne PKI, öffentliches ACME). Eine neue Server-Adresse gilt nach einem Neustart; das selbst erzeugte TLS-Zertifikat wird dann für den neuen Namen neu erstellt (eigene Zertifikate bleiben unangetastet). Ein Modul lässt sich nur ausschalten, solange es keine gültigen (nicht abgelaufenen, nicht gesperrten) Zertifikate aus dieser Quelle gibt.

---

## 4. Ein- und ausschaltbare Feldverschlüsselung

AutoCert speichert sämtliche Daten transaktional in eingebettetem SQLite und unterstützt zwei wählbare Speichermodi für Geheimnisse (Private Keys, Mandanten-DEKs, DNS-/Appliance-API-Tokens):

1. **Aktiviert (`AUTOCERT_DB_ENCRYPTION_ENABLED=true`, Standard `v=1`):**
   - Zweistufige **AES-256-GCM Envelope Encryption** (eigener `DEK` pro Mandant, geschützt durch den Master-`KEK` in `/run/secrets/autocert_master_key`, gebunden per GCM-`AAD`; Subkeys für globale Secrets und Sessions werden per **HKDF-SHA256** abgeleitet). Im Modus `v=1` lehnt `EnvelopeVault` unverschlüsselte `v=0`-Einträge strikt ab.
2. **Deaktiviert (`AUTOCERT_DB_ENCRYPTION_ENABLED=false`, Modus `v=0`):**
   - Geheimnisse liegen lesbar im Klartext in der Datenbank (z. B. für Debugging, Alpha-Tests oder Umgebungen mit bereits bestehender Storage-/VM-Vollverschlüsselung). *Hinweis: Lokale Benutzerpasswörter bleiben in jedem Modus immer mit `Argon2id` gehasht.*
3. **Verlustfreie Live-Migration im WebGUI:**
   - Ein `GlobalSuperAdmin` kann unter **System → Datenbank & Verschlüsselung** jederzeit zwischen `EIN (AES-256-GCM)` und `AUS (Klartext)` wechseln. Das Abschalten verlangt eine ausdrückliche Bestätigung (`KLARTEXT` eintippen). AutoCert konvertiert alle vorhandenen Datensätze atomar und protokolliert den Vorgang im SHA-256-Audit-Log.

---

## 5. Wartungsarme Auto-Updates & Verschlüsselte Backups

1. **OS-Sicherheitsupdates:** `deploy/linux-vm/host-hardening.sh` aktiviert `unattended-upgrades` und `ufw`.
2. **Container-Updates mit Rollback-Garantie:** `deploy/linux-vm/autocert-update.sh` zieht vor jedem Update automatisch ein AES-256-verschlüsseltes Backup und führt bei fehlgeschlagenem `/healthz`-Check sofort ein Rollback auf das vorherige Container-Image durch.
3. **Agent-Updates:** Ein `autocert-agent` spielt ein Update nur ein, wenn **SHA-256-Digest** und **Ed25519-Signatur** stimmen und das neue Programm seinen `--self-test` besteht. Der Server verteilt die signierten Programme seiner eigenen Version – manuell oder im Wartungsfenster des Mandanten (Kapitel 5, Abschnitt 2). Ohne Internet importierst du sie unter *Verwaltung › System › Sicherheit & Backup*.
4. **Geplante Backups:** `AUTOCERT_BACKUP_SCHEDULE_HOURS` / `AUTOCERT_BACKUP_RETENTION_DAYS` steuern Intervall und Aufbewahrung. Backups sind immer AES-256-GCM-verschlüsselt (unabhängig von der Feldverschlüsselung) und werden nach dem Schreiben geprüft; Fehler werden geloggt und auditiert. Sie enthalten den Zustand und die Zertifikats-Zeitleisten (`cert_events`). Offline prüfen/entpacken: `autocert-cli backup-verify <datei.enc>` / `backup-extract <datei.enc> <out.json>` (Master-Key aus `AUTOCERT_MASTER_KEY_FILE`).
5. **Agent-Reload-Kommandos:** Der Agent führt nur freigegebene Reload-Kommandos aus (`systemctl reload/restart <Unit>`, `nginx -s reload`, …); weitere exakte Kommandos über `AUTOCERT_AGENT_ALLOWED_RELOAD` (`;`-getrennt) am Agenten.
6. **Backup herunterladen** (*System › Sicherheit*, nur Superadmins nach erneuter Passworteingabe): eine Datei `autocert-backup-<zeit>.acbk` (Format v4) mit Zustand, Audit-Kette und Master-Key, verschlüsselt mit einem eigenen Passwort (mind. 12 Zeichen, Argon2id + AES-256-GCM; die KDF-Parameter sind kryptografisch an die GCM-AAD gebunden). **Ohne dieses Passwort ist das Backup wertlos** – niemand kann es zurücksetzen. Ein zeitgesteuerter Export per SFTP/SCP ist als spätere Erweiterung vorgesehen.
7. **Master-KEK rotieren (Offline):** Bei gestopptem Server ersetzt `autocert-cli rotate-kek` den Master-KEK, wickelt alle Mandanten-DEKs sowie globalen Secrets neu ein, signiert die Audit-HMAC-Kette neu um und legt eine `0600`-Sicherungskopie des alten Keys an.
8. **Wiederherstellen** – offline und nur in ein leeres Datenverzeichnis; vorhandene Daten oder einen vorhandenen Master-Key überschreibt der Befehl nie:
   - Nativ: Dienst stoppen, Datenverzeichnis und Master-Key-Datei wegsichern, dann `autocert-cli backup-restore autocert-backup.acbk <datenverzeichnis>`. Das Passwort kommt aus `AUTOCERT_BACKUP_PASSWORD_FILE` oder von stdin, der Master-Key wird nach `AUTOCERT_MASTER_KEY_FILE` geschrieben.
   - Docker Compose (die CLI steckt im Server-Image):
   ```bash
   C="docker compose -f deploy/docker/docker-compose.yml --env-file .env"
   $C stop autocert-server
   # alte Daten im Volume beiseitelegen (nichts wird gelöscht)
   docker run --rm -v autocert_autocert_data:/data busybox sh -c 'mkdir /data/vor-restore && mv /data/autocert.db* /data/autocert_state.json /data/vor-restore/'
   # Restore; der Master-Key landet zunächst im Volume
   $C run --rm --no-deps --entrypoint /usr/local/bin/autocert-cli -e AUTOCERT_MASTER_KEY_FILE=/data/restored-master.key \
     -v "$PWD/autocert-backup.acbk:/restore/backup.acbk:ro" autocert-server backup-restore /restore/backup.acbk /data
   # Master-Key als Secret übernehmen, den alten aufbewahren
   mv secrets/autocert_master_key secrets/autocert_master_key.vor-restore
   docker run --rm -v autocert_autocert_data:/data busybox sh -c 'cat /data/restored-master.key && rm /data/restored-master.key' > secrets/autocert_master_key
   chmod 600 secrets/autocert_master_key
   $C up -d autocert-server
   ```
   Anmeldung, CAs, Zertifikate und Audit-Kette entsprechen danach dem Stand des Backups.

---

## 6. Nativer Betrieb ohne Docker (Pure-Go SQLite auf Linux & Windows)

AutoCert benötigt im Einzelserver-Betrieb **kein Docker und keinen externen Datenbankserver**. AutoCert nutzt eine eingebettete **Pure-Go SQLite-Datenbank (WAL-Modus)** unter `data/autocert.db` (konfigurierbar über `AUTOCERT_SQLITE_PATH`) und lädt eine `.env`-Datei automatisch aus dem Arbeits- oder Binary-Verzeichnis.

### Linux (systemd-Dienst)
1. Binary (`autocert-server`) sowie `deploy/systemd/autocert.service` nach `/opt/autocert/` kopieren.
2. Service-Benutzer anlegen und Verzeichnisrechte härten:
   `sudo useradd -r -s /usr/sbin/nologin autocert && sudo chown -R autocert:autocert /opt/autocert`
3. `.env` in `/opt/autocert/.env` anlegen.
4. Dienst aktivieren:
   `sudo cp deploy/systemd/autocert.service /etc/systemd/system/ && sudo systemctl enable --now autocert`

### Windows Server (Nativer Windows-Dienst)
0. Binaries beschaffen: mit `make dist-windows` bauen (benötigt Docker und `make`, also Linux, macOS oder WSL; Ergebnis in `dist/` mit `SHA256SUMS.txt`) oder aus dem GitHub-Release eines Versions-Tags nehmen (gebaut von `.github/workflows/release.yml`; ohne Signatur-Zertifikat unsigniert – Prüfsumme kontrollieren; Windows SmartScreen warnt).
   - **Signieren (optional):** `make dist-windows SIGN_PFX=codesign.pfx SIGN_PASS_FILE=codesign.pass` signiert per Authenticode (osslsigncode im Container), mit `SIGN_TIMESTAMP_URL=http://timestamp.digicert.com` samt RFC-3161-Zeitstempel (die Signatur bleibt dann über den Ablauf des Zertifikats hinaus gültig). Im Release-Workflow über die Secrets `WINDOWS_SIGN_PFX_B64` (PFX, Base64) und `WINDOWS_SIGN_PASSWORD` sowie die Variable `SIGN_TIMESTAMP_URL`. Ein Zertifikat der internen CA (Profil „Code Signing“) hilft nur auf Rechnern, die deren Root vertrauen (z. B. per GPO verteilt); SmartScreen-Reputation gibt es nur mit einem öffentlichen OV-/EV-Code-Signing-Zertifikat.
1. `autocert-server.exe` (die Release-Datei `autocert-server-windows-amd64.exe` entsprechend umbenennen) und `.env` in einen geschützten Ordner (z. B. `C:\Program Files\AutoCert\`) legen.
2. Als Administrator installieren & starten:
   - `autocert-server.exe --service install`
   - `sc start AutoCert`
   *(Deinstallation: `sc stop AutoCert` und `autocert-server.exe --service uninstall`)*
3. Windows-Firewall für die benötigten Ports öffnen (`:8443` Admin, `:8444` ACME, `:8446` Agent, `:8080` CRL/OCSP, optional `:8445` Win-CA).

---

## 7. Anmeldung über Active Directory (LDAPS) und Microsoft Entra ID

Konten werden **vorab** unter *Benutzer & RBAC* angelegt: Quelle „Active Directory“ oder „Microsoft Entra ID“, Benutzername = UPN (z. B. `max@firma.ch`), Rolle wie bei lokalen Konten. AutoCert speichert für diese Konten kein Passwort. Eine automatische Zuordnung über AD-/Entra-Gruppen gibt es noch nicht.

- **Active Directory:** Unter *SSO* den Domain Controller (`dc.firma.local:636`) und den Domain-Suffix eintragen. Die Anmeldung prüft Benutzername und Passwort per LDAPS-Bind (TLS ≥ 1.2) gegen diesen DC; fehlt `@`, wird der Suffix ergänzt. Bruteforce-Schutz und lokale TOTP-MFA gelten weiter.
- **Microsoft Entra ID:** In Entra eine App-Registrierung (Web) anlegen, Redirect-URI `https://<autocert>:8443/api/v1/auth/entra/callback`, optional ein Client Secret. Unter *SSO* Tenant-ID (GUID, nicht `common`), Client-ID, Secret und dieselbe Redirect-URL eintragen. Die Anmeldeseite zeigt dann „Mit Microsoft anmelden“. AutoCert nutzt Authorization Code + PKCE, prüft das ID-Token (Signatur über die JWKS des Tenants, Aussteller, Audience, Tenant, Gültigkeit, Nonce) und übergibt die Sitzung über einen Einmal-Code – das Token steht nie in der URL. Die MFA liefert Entra (Conditional Access).

**Checkliste für den ersten Test:**
1. AD: *SSO › Verbindungstest* mit einem Testkonto – muss „Bind erfolgreich“ melden.
2. AD-Konto mit UPN anlegen, abmelden, mit Kurzname und Domänen-Passwort anmelden; ein falsches Passwort muss abgelehnt werden.
3. Entra: Konto mit UPN anlegen, „Mit Microsoft anmelden“, nach der Rückkehr ist man angemeldet.
4. Entra mit einem Microsoft-Konto ohne AutoCert-Benutzer: Die Anmeldeseite meldet den Fehler, das Audit-Log enthält `auth.login_failed`.
