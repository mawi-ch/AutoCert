# 02 – Installation, Linux-VM-Härtung, Auto-Updates & Backup

## 1. Empfohlene Basis-Plattform

Für minimalen Wartungsaufwand bei maximaler Sicherheit wird **AutoCert** auf einer schlanken **Debian 12 (Bookworm) Minimal-VM** oder **Ubuntu 24.04 LTS Server Minimal-VM** (2 vCPU, 4 GB RAM, 30 GB SSD) mit Docker Compose / Podman betrieben.

- **Kein Node.js im Produktivbetrieb:** Das Web-Frontend ist direkt in das statische Go-Binary `autocert-server` eingebettet (`embed.FS`).
- **Distroless Non-Root Container:** Der Server läuft als unprivilegierter Benutzer (`UID 65532`), mit `read_only: true` Dateisystem, `cap_drop: [ALL]` und `no-new-privileges: true`.

---

## 2. Netzwerk- & Firewall-Konzept (Null eingehende Internet-Ports)

| Port | Protokoll | Dienst | Empfohlene Freigabe (Intern / WAN) |
| :--- | :--- | :--- | :--- |
| **Ausgehend `443` / `53`** | HTTPS / DNS | ACME CA & DNS-01 API | Ausgehend ins Internet erlauben (**kein Inbound!**) |
| **Eingehend `8443`** | HTTPS (TLS 1.2/1.3) | Admin Web-UI & Admin-CLI | **Nur** aus Admin-/Jump-Host-Subnetz + IP-Allowlist |
| **Eingehend `8444`** | HTTPS / mTLS | Interner ACME-Server & `autocert-agent` / Site-Relay | Internes Servernetz (bzw. ausgehend vom Kunden-Relay) |
| **Eingehend `8080`** | Plain HTTP (Read-Only) | RFC-5280 CRL (`.crl`, `.pem`, `.json`) & OCSP | Alle internen Clients, die Sperrlisten lokal abfragen |

---

## 3. Schritt-für-Schritt-Installation

```bash
# 1. Host-Härtung & Unattended-Upgrades ausführen (Admin-Netz & Server-Netz übergeben)
sudo bash deploy/linux-vm/host-hardening.sh "10.99.0.0/24" "10.0.0.0/8"

# 2. Repository nach /opt/autocert klonen & .env anpassen
sudo git clone git@github.com:mawi-ch/AutoCert.git /opt/autocert
cd /opt/autocert
sudo cp .env.example .env
sudo chmod 600 .env

# 3. Master-KEK prüfen (wurde durch host-hardening.sh mit Modus 0600 erzeugt)
ls -l /opt/autocert/secrets/autocert_master_key

# 4. Stack bauen & starten
sudo docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build
```

Beim allerersten Start erzeugt AutoCert (sofern `AUTOCERT_BOOTSTRAP_ADMIN_PASSWORD` leer gelassen wurde) ein starkes Einmal-Passwort im Container-Log (`docker logs autocert-autocert-server-1`). Aktivieren Sie unmittelbar nach dem ersten Login **TOTP-MFA** (z. B. in Bitwarden oder Microsoft Authenticator).

---

## 4. Wartungsarme Auto-Updates & Verschlüsselte Backups

1. **OS-Sicherheitsupdates:** `unattended-upgrades` installiert kritische Debian/Ubuntu-Security-Patches automatisch. Dank Auto-Unseal über das geschützte Docker-Secret `/run/secrets/autocert_master_key` starten Issuing-Sub-CAs und ACME-Dienste nach einem nächtlichen Reboot ohne manuellen Eingriff wieder durch (während eigene **Root-CAs** weiterhin per Passphrase offline gesperrt bleiben).
2. **Container-Updates mit Rollback-Garantie:** Binden Sie `deploy/linux-vm/autocert-update.sh` als wöchentlichen Cronjob/systemd-Timer ein:
   ```bash
   0 3 * * 0 root AUTOCERT_DIR=/opt/autocert /opt/autocert/deploy/linux-vm/autocert-update.sh >> /var/log/autocert-update.log 2>&1
   ```
   Vor jedem Update wird ein AES-256-verschlüsselter PostgreSQL-Dump abgelegt; schlägt der `/healthz`-Check nach dem Update fehl, rollt das Skript automatisch auf das vorherige Image zurück.
3. **Agent-Auto-Updates:** Alle `autocert-agent`-Instanzen prüfen bei Updates verpflichtend den **SHA-256-Hash** sowie die **Ed25519-Signatur** und führen vor dem Austausch `--self-test` aus.
