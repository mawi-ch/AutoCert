# 04 – Interne PKI, Zertifikats-Tresor (`.pfx` / Import), ACME-EAB & CRL/AD-CDP

## 1. Zweistufige CA-Hierarchie & AD-CS CSR-Workflow

1. **Eigene 2-stufige PKI:**
   - **Root-CA (`ECDSA-P384` / `RSA-4096`):** Wird mit Ihrer Admin-Passphrase (`Argon2id`) versiegelt und bleibt im Normalbetrieb gesperrt (`locked_offline`).
   - **Issuing Sub-CA:** Wird einmalig mit der Root-CA signiert und übernimmt den täglichen ACME-, Zertifikats-, CRL- und OCSP-Betrieb.
2. **Betrieb als Sub-CA unter Microsoft AD CS / Offline-Root-CA:**
   - Unter *Interne PKI* erzeugen Sie einen externen Sub-CA-CSR (`pending_csr`).
   - Nach Signierung durch Ihre Unternehmens-Root-CA importieren Sie das ausgestellte Sub-CA-Zertifikat samt Chain im WebGUI unter **Tresor (.pfx) & CRL-Push -> AD-CS CSR Aktivierung**.

---

## 2. Zertifikats-Tresor: Auditierter `.pfx`-Export & Fremd-Import

Im Menü **Tresor (.pfx) & CRL-Push** stehen für alle Zertifikate folgende Funktionen bereit:
- **Öffentlicher PEM-Download:** Einzelzertifikat (`.crt`) und vollständige Kette (`fullchain.pem`).
- **Passwortgeschützter PKCS#12 (`.pfx`) & PEM-Key-Export:** Erfordert ein Schutzpasswort (mindestens 6 Zeichen) sowie mindestens die Rolle `PKIOperator` oder `TenantAdmin`. Jeder Schlüssel-Export wird unveränderlich als `cert.private_key_exported` in der SHA-256-Audit-Hashkette protokolliert.
- **Import bestehender Zertifikate:** Vorhandene `.pfx`/`.p12`-Dateien oder PEM-Paare können per Datei-Upload in den Tresor geladen werden (inkl. kryptografischer Prüfung, ob Private Key und Public Key zusammenpassen).

---

## 3. Interner ACME-Server (`:8444`) & Sperrlisten (`:8080` + 5 CRL-Publisher)

- **Interner ACME mit EAB-Policies:** Erlaubt Synology DSM, Windows (`win-acme`) und Linux (`certbot`) den automatischen Bezug interner Zertifikate – dank `allow_preauthorized` auch ohne geöffneten Port 80 auf dem Zielsystem. EAB-Tokens lassen sich jederzeit im Reiter *EAB-Tokens* einsehen und sperren.
- **Lokale Bereitstellung auf Port `8080` (Plain HTTP gemäss RFC 5280):**
  - `/crl/<subca-slug>.crl` (DER binär für Windows/AD/FortiGate/NetScaler)
  - `/crl/<subca-slug>.crl.pem`, `.crl.json`, `.crl.csv` sowie `/ocsp/<subca-slug>`
- **Geführte CRL-Publisher im WebGUI:**
  - `smb_share` (Windows SMB/UNC oder lokales Webverzeichnis)
  - `ad_ldap_cdp` (Direktes LDAPS-Update des Active Directory `cRLDistributionPoint`)
  - `sftp_scp` (DMZ-/Public-Webserver via OpenSSH)
  - `s3_blob` (S3 / MinIO / Azure Blob Storage)
  - `webhook_rest` (HMAC-SHA256 signierter JSON-Webhook)
