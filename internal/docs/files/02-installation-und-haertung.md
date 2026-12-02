# 02 – Installation, Linux-VM-Härtung, Schaltbare DB-Verschlüsselung & Updates

## 1. Empfohlene Basis-Plattform

Für minimalen Wartungsaufwand bei maximaler Sicherheit wird **AutoCert** auf einer schlanken **Debian 12 (Bookworm)** oder **Ubuntu 24.04 LTS Server Minimal-VM** (2 vCPU, 4 GB RAM, 30 GB SSD) mit Docker Compose betrieben.

- **Kein Node.js im Produktivbetrieb:** Das **React 19 + TypeScript + Tailwind CSS v4** WebGUI wird beim Multi-Stage-Image-Build statisch kompiliert und via Go `embed.FS` direkt in `autocert-server` eingebettet.
- **Distroless Non-Root Container:** Der Server läuft als unprivilegierter Benutzer (`UID 65532`), mit `read_only: true` Dateisystem, `cap_drop: [ALL]` und `no-new-privileges: true`.

---

## 2. Netzwerk- & Firewall-Konzept (Null eingehende Internet-Ports)

| Port | Protokoll | Dienst | Empfohlene Freigabe (Intern / WAN) |
| :--- | :--- | :--- | :--- |
| **Ausgehend `443` / `53`** | HTTPS / DNS | ACME CA & DNS-01 API | Ausgehend ins Internet erlauben (**kein Inbound!**) |
| **Eingehend `8443`** | HTTPS (TLS 1.2/1.3) | Admin WebGUI & Admin-CLI | **Nur** aus Admin-/Jump-Host-Subnetz + IP-Allowlist |
| **Eingehend `8444`** | HTTPS / mTLS | Interner ACME-Server & `autocert-agent` / Site-Relay | Internes Servernetz (bzw. ausgehend vom Kunden-Relay) |
| **Eingehend `8080`** | Plain HTTP (Read-Only) | RFC-5280 CRL (`.crl`, `.pem`, `.json`, `.csv`) & OCSP | Alle internen Clients zur Sperrlistenprüfung |

---

## 3. Ein- und ausschaltbare PostgreSQL-Feldverschlüsselung

AutoCert speichert sämtliche Daten transaktional in **PostgreSQL 17** und unterstützt zwei wählbare Speichermodi für Geheimnisse (Private Keys, Mandanten-DEKs, DNS-/Appliance-API-Tokens):

1. **Aktiviert (`AUTOCERT_DB_ENCRYPTION_ENABLED=true`, Standard `v=1`):**
   - Zweistufige **AES-256-GCM Envelope Encryption** (eigener `DEK` pro Mandant, geschützt durch den Master-`KEK` in `/run/secrets/autocert_master_key`, gebunden per GCM-`AAD`).
2. **Deaktiviert (`AUTOCERT_DB_ENCRYPTION_ENABLED=false`, Modus `v=0`):**
   - Geheimnisse liegen lesbar im Klartext in PostgreSQL (z. B. für Debugging, Alpha-Tests oder Umgebungen mit bereits bestehender Storage-/VM-Vollverschlüsselung ohne Master-Keyfile-Abhängigkeit). *Hinweis: Lokale Benutzerpasswörter bleiben in jedem Modus immer mit `Argon2id` gehasht.*
3. **Verlustfreie Live-Migration im WebGUI:**
   - Ein `GlobalSuperAdmin` kann unter **PostgreSQL, Crypto & Audit** jederzeit zwischen `EIN (AES-256-GCM)` und `AUS (Klartext)` wechseln. AutoCert konvertiert dabei alle vorhandenen Datensätze atomar in PostgreSQL um und protokolliert den Vorgang im SHA-256-Audit-Log.

---

## 4. Wartungsarme Auto-Updates & Verschlüsselte Backups

1. **OS-Sicherheitsupdates:** `deploy/linux-vm/host-hardening.sh` aktiviert `unattended-upgrades` und `ufw`.
2. **Container-Updates mit Rollback-Garantie:** `deploy/linux-vm/autocert-update.sh` zieht vor jedem Update automatisch ein AES-256-verschlüsseltes PostgreSQL-Backup und führt bei fehlgeschlagenem `/healthz`-Check sofort ein Rollback auf das vorherige Container-Image durch.
3. **Agent-Auto-Updates:** Alle `autocert-agent`-Instanzen verifizieren vor einem Update verpflichtend den **SHA-256-Digest** sowie die **Ed25519-Signatur** und testen das neue Binary per `--self-test`.


---

## 5. Nativer Betrieb ohne Docker (Pure-Go SQLite auf Linux & Windows)

AutoCert benötigt im Einzelserver-Betrieb **kein Docker und keinen externen Datenbankserver**. Wenn `AUTOCERT_DATABASE_URL` leer bleibt, nutzt AutoCert automatisch eine eingebettete **Pure-Go SQLite-Datenbank (WAL-Modus)** unter `data/autocert.db` (konfigurierbar über `AUTOCERT_SQLITE_PATH`) und lädt eine `.env`-Datei automatisch aus dem Arbeits- oder Binary-Verzeichnis.

### Linux (systemd-Dienst)
1. Binary (`autocert-server`) sowie `deploy/systemd/autocert.service` nach `/opt/autocert/` kopieren.
2. Service-Benutzer anlegen und Verzeichnisrechte härten:
   `sudo useradd -r -s /usr/sbin/nologin autocert && sudo chown -R autocert:autocert /opt/autocert`
3. `.env` in `/opt/autocert/.env` anlegen (`AUTOCERT_DATABASE_URL` leer lassen für SQLite).
4. Dienst aktivieren:
   `sudo cp deploy/systemd/autocert.service /etc/systemd/system/ && sudo systemctl enable --now autocert`

### Windows Server (Nativer Windows-Dienst)
1. `autocert-server.exe` und `.env` in einen geschützten Ordner (z. B. `C:\Program Files\AutoCert\`) legen (`AUTOCERT_DATABASE_URL` leer lassen für SQLite).
2. Als Administrator installieren & starten:
   - `autocert-server.exe --service install`
   - `sc start AutoCert`
   *(Deinstallation: `sc stop AutoCert` und `autocert-server.exe --service uninstall`)*
3. Windows-Firewall für die benötigten Ports öffnen (z. B. `:8443` Admin, `:8444` ACME/Agent, `:8080` CRL/OCSP, optional `:8445` Win-CA).
