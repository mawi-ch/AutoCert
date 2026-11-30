# 04 – Interne PKI, Sub-CA, ACME-EAB & Sperrlisten (CRL / OCSP / AD-CDP)

## 1. CA-Hierarchie: Eigene 2-Stufen-PKI oder AD-CS Sub-CA

AutoCert erzwingt das Prinzip, dass niemals End-Entity-Zertifikate direkt von einer Root-CA ausgestellt werden:

1. **Variante A – Eigene 2-stufige PKI in AutoCert:**
   - Erstellen einer **Root-CA** (`ECDSA-P384` oder `RSA-4096`, z. B. 15 Jahre). Der Private Key wird mit Ihrer **Root-Offline-Passphrase (`Argon2id`)** plus Mandanten-DEK versiegelt und bleibt im Alltag gesperrt (`locked_offline`).
   - Ableiten einer **Issuing Sub-CA** (z. B. 5 Jahre, optional mit `PermittedDNSDomains` Name Constraints wie `firma.intern`). Nur die Issuing Sub-CA ist im laufenden Betrieb für ACME und Sperrlisten aktiv.
   - Verteilen Sie das Root-CA-Zertifikat einmalig per Active Directory Gruppenrichtlinie (*Computerkonfiguration -> Windows-Einstellungen -> Sicherheitseinstellungen -> Richtlinien für öffentlichen Schlüssel -> Vertrauenswürdige Stammzertifizierungsstellen*) bzw. Intune/MDM.

2. **Variante B – Einbindung unter bestehender Unternehmens-Root-CA / Microsoft AD CS:**
   - Im Web-UI unter *Interne PKI -> Issuing Sub-CA* das Feld *Parent Root-CA ID* leer lassen -> AutoCert erzeugt den privaten Schlüssel im verschlüsselten Vault und gibt Ihnen einen **Sub-CA CSR** aus.
   - Signieren Sie diesen CSR an Ihrer bestehenden Offline-Root-CA oder AD CS (Vorlage *Subordinate Certification Authority*) und importieren Sie das ausgestellte Sub-CA-Zertifikat samt Kette.

---

## 2. Interner ACME-Server mit EAB-Policies (Synology, Windows, Linux)

Der interne ACME-Server läuft getrennt auf **Port `8444`**:
`https://<autocert-fqdn>:8444/acme/<subca-slug>/directory`

Über **External Account Binding (EAB)** legen Sie exakt fest, welches Gerät welche FQDNs/Wildcards von welchen Quell-IPs beziehen darf. Ist `allow_preauthorized = true` gesetzt, muss auf dem Zielsystem **kein Port 80** geöffnet sein!

### Synology DSM 7.x
1.Root-CA unter *Systemsteuerung -> Sicherheit -> Zertifikat* importieren (oder per Aufgabenplaner in `/etc/ssl/certs` hinterlegen).
2. Über `acme.sh` / Aufgabenplaner oder DSM-ACME-Dialog die Directory-URL sowie `EAB KID` und `EAB HMAC` aus dem AutoCert-Web-UI eintragen.

### Windows Server (`win-acme` / `wacs.exe`)
```powershell
wacs.exe --baseuri "https://autocert.intern.lan:8444/acme/corp-issuing-01/directory" `
  --eab-key-identifier "eab-..." --eab-key "<HMAC>" `
  --target manual --host app01.intern.lan --store certificatestore
```

### Linux (`certbot`)
```bash
certbot certonly --standalone \
  --server "https://autocert.intern.lan:8444/acme/corp-issuing-01/directory" \
  --eab-kid "eab-..." --eab-hmac-key "<HMAC>" \
  -d web01.intern.lan
```

---

## 3. Sperrlisten (CRL / OCSP) & Automatischer Drittsystem-Push

Gemäss **RFC 5280** stellt AutoCert Sperrlisten und OCSP unauthentifiziert per **Plain HTTP auf Port `8080`** bereit:
- **DER (Binär für Windows/AD/FortiGate/NetScaler):** `http://<crl-host>:8080/crl/<subca-slug>.crl`
- **PEM (für NGINX/Apache/OpenSSL):** `http://<crl-host>:8080/crl/<subca-slug>.crl.pem`
- **JSON & CSV (für Automation/SIEM):** `.crl.json` / `.crl.csv`
- **OCSP-Responder (RFC 6960):** `http://<crl-host>:8080/ocsp/<subca-slug>`

### Automatische CRL-Push-Publisher
Bei jedem Widerruf sowie zyklisch überträgt AutoCert die aktualisierten Sperrlisten automatisch über:
1. **`sftp_scp`**: Atomarer Upload auf externe Webserver / DMZ-Reverse-Proxies.
2. **`s3_blob`**: Direkt-Upload in S3 / MinIO / Azure Blob Storage.
3. **`smb_share`**: Ablage auf Windows-DFS-/SMB-Freigaben (`\\dc01\PKI\CRL`).
4. **`ad_ldap_cdp`**: Direktes LDAPS-Update des Attributs `certificateRevocationList;binary` im Active Directory `CN=CDP,CN=Public Key Services,CN=Services,CN=Configuration,DC=...` (auch über den Site-Relay-Agenten in entfernten Kundennetzen!).
5. **`webhook_rest`**: HMAC-SHA256-signierter JSON-Push an Drittsysteme.
