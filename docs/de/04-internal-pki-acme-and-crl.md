# Interne PKI, Zertifikatsspeicher (`.pfx`), ACME-EAB & Sperrlisten

## 1. Zweistufige CA-Hierarchie & Anbindung an Offline-Root-CAs (XCA / OpenSSL / AD CS)

AutoCert unterstützt zwei Betriebsmodelle für deine interne PKI:

1. **Eigene 2-stufige PKI in AutoCert:**
   - **Root-CA (`ECDSA-P384` / `ECDSA-P256` / `RSA-4096` / `Ed25519`):** Wird mit deiner Admin-Passphrase (`Argon2id`) versiegelt und bleibt im Normalbetrieb gesperrt (`locked_offline`). Mit *Root-CRL erneuern* lässt sich ihre 1-Jahres-CRL manuell auffrischen; läuft sie unter 30 Tage ab, warnt das Monitoring.
   - **Issuing Sub-CA:** Wird einmalig mit der Root-CA signiert (optional mit Zweck-/EKU-Beschränkung, max. Endzertifikatslaufzeit und erweiterten Name Constraints inkl. Excluded DNS, IP-CIDRs und E-Mail) und übernimmt den täglichen ACME-, Zertifikats-, CSR-Signierungs-, CRL- und OCSP-Betrieb. Sub-CAs eigener Roots lassen sich bei Bedarf über die Root-CA unwiderruflich sperren (`revoke`).
2. **Betrieb als Issuing Sub-CA unter einer bestehenden Offline-Root-CA (z. B. XCA, OpenSSL, Easy-RSA, EJBCA oder Microsoft AD CS):**
   - Unter **Interne CA & Zertifikate** lässt du das Feld *Übergeordnete Root-CA* leer und erzeugst einen **externen Sub-CA-CSR** (`pending_csr`).
   - Diesen CSR signierst du in deiner bestehenden Offline-Root-CA:
     - **In XCA (X Certificate and Key Management):** CSR importieren → Tab *Sign* → Vorlage **`[default] CA`** wählen (wichtig: `Basic Constraints: CA=TRUE`, `Key Usage: Certificate Sign, CRL Sign`, `Path Length` beachten).
     - **In Microsoft AD CS:** `certreq -submit -attrib "CertificateTemplate:SubCA" subca.csr subca.cer`
     - **Mit OpenSSL / Easy-RSA:** Mit der `v3_intermediate_ca` Extension signieren.
   - Anschliessend lädst du das signierte Sub-CA-Zertifikat samt Root-CA-Kette im WebGUI unter **Zertifikatsspeicher (.pfx) & Sperrlisten → Sub-CA CSR aktivieren** hoch.

---

## 2. Zertifikatsspeicher: Auditierter `.pfx`-Export & Fremd-Import

Im Menü **Zertifikatsspeicher (.pfx) & Sperrlisten** stehen für alle Zertifikate folgende Funktionen bereit:
- **Öffentlicher PEM-Download:** Einzelzertifikat (`.crt`) und vollständige Kette (`fullchain.pem`).
- **Passwortgeschützter PKCS#12 (`.pfx`) & PEM-Key-Export:** Erfordert ein Schutzpasswort (mindestens 12 Zeichen, 100'000 PBKDF2-Iterationen) und die eigene Berechtigung `certs:export_key` (Rollen `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; ein `DeployOperator` darf auf bestehende Ziele ausrollen, aber weder Schlüssel herunterladen noch Ziele anlegen, da ein neues Ziel bestimmt, wohin der Schlüssel geht). Daneben stehen `.cer`, `.chain.pem` und `.p7b` (PKCS#7) zur Verfügung. Jeder Schlüssel-Export – und jeder abgelehnte Versuch – wird unveränderlich als `cert.private_key_exported` bzw. `cert.private_key_export_denied` in der SHA-256-Audit-Hashkette protokolliert.
- **Import bestehender Zertifikate:** Vorhandene `.pfx`/`.p12`-Dateien oder PEM-Paare können per Datei-Upload in den Tresor geladen werden (inkl. kryptografischer Prüfung, ob Private Key und Public Key zusammenpassen).
- **API-Antworten enthalten nie versiegelte Geheimnisse:** Private Keys, Zugangsdaten und Mandanten-Schlüssel werden von keinem Listen- oder Detail-Endpunkt ausgeliefert.

---

## 3. Interner ACME-Server (`:8444`) & Sperrlisten (`:8080` + 5 CRL-Publisher)

- **Interner ACME mit EAB-Policies:** Erlaubt Synology DSM, Windows (`win-acme`) und Linux (`certbot`) den automatischen Bezug interner Zertifikate – dank `allow_preauthorized` auch ohne geöffneten Port 80 auf dem Zielsystem. EAB-Tokens lassen sich jederzeit im Reiter *EAB-Tokens* einsehen und sperren.
- **Zugang ohne EAB (optional, pro Quelle):** Unter *Client-Zugang* lässt sich pro Sub-CA und pro Public-Proxy (DNS-Provider) „EAB verlangen“ abschalten. Dann sind Konten ohne EAB erlaubt – aber nur aus den angegebenen Quell-Netzen (CIDR) und nur für die angegebenen Domains; beides ist Pflicht. Intern müssen solche Konten jeden Namen per `http-01` (Port 80 auf dem Ziel) oder `dns-01` beweisen, Wildcards per `dns-01`; Systeme, die keine Challenge erfüllen können, brauchen ein EAB-Token mit `allow_preauthorized`. Beim Public-Proxy prüft die öffentliche CA per DNS-01. Standard bleibt „EAB verlangen“.
- **Sicherheit der Konten & RFC-8555-Endpunkte:** Jede ACME-Anfrage ist per JWS mit dem Kontoschlüssel signiert (ES256/ES384/EdDSA/RS256/PS256), jede Nonce gilt einmal, ein Konto gilt nur für die Sub-CA bzw. den Proxy, unter dem es angelegt wurde. EAB-Tokens binden sich an den ersten Konto-Thumbprint und unterstützen `allow_wildcards`, Laufzeit sowie Stunden-Quota. Der interne ACME-Server unterstützt ausserdem **`revokeCert`** (§7.6, per Konto-`kid` oder Zertifikats-`jwk` mit sofortiger CRL-Aktualisierung) und **`keyChange`** (§7.3.5). Widerruf oder Ablauf eines EAB-Tokens wirken sofort.
- **Challenges:** `http-01` (Weiterleitungen nur auf http/https an Port 80/443, höchstens 10) und `dns-01` (TXT `_acme-challenge.<name>`, abgefragt über den DNS-Server aus *System*, sonst den des Systems). `tls-alpn-01` (RFC 8737) gibt es noch nicht.
- **dns-01 für interne Zonen – woher kommen die DNS-Daten?** Den TXT `_acme-challenge.<name>` setzt **der Client selbst** (certbot, lego, win-acme, acme.sh …) mit seinem eigenen DNS-Plugin, z. B. per RFC 2136 (TSIG) auf AD-DNS oder BIND. AutoCert speichert dafür keine DNS-Zugangsdaten und **liest den TXT nur**. Gelesen wird über *System › Zugangspunkte*: Unter **„DNS-Server pro Zone“** lässt sich je Zone ein Server eintragen (z. B. `corp.local` → `10.0.0.53`, gilt auch für alle Unterzonen; die längste passende Zone gewinnt). Für alle anderen Namen gilt „DNS-Server für dns-01-Prüfungen“, ist der leer, der Resolver des Systems. Dieselbe Zuordnung nutzen CAA-, Propagations- und DNS-Prüfungen öffentlicher Bestellungen (Split-DNS).
- **Domain-Muster** für EAB-Tokens und Zugang ohne EAB: exakter Name (`nas.example.com`), `*.example.com` (alle Subdomains, nicht `example.com` selbst), Platzhalter nur im ersten Label (`nas*.example.com` passt auf `nas1.example.com`, nie auf `nas.evil.com`) oder `*` (alles). Andere Muster lehnt AutoCert beim Speichern ab.
- **Erneuern mit gleichen Werten:** „Erneuern“ in der Detailansicht stellt ein internes Zertifikat mit gleicher CA, Profil, Namen, Algorithmus und Laufzeit neu aus, hängt die Ziele um und verteilt neu (`POST /api/v1/certificates/{id}/renew`). Das alte Zertifikat lässt sich nach n Tagen sperren (Grund `superseded`; 0 = sofort, leer = nicht). Automatisch erneuert wird `RenewBeforeDays` vor Ablauf (Standard 14), höchstens ein Drittel der Laufzeit; Fehlschläge und ablaufende Zertifikate lösen Alarme aus.
- **Eingaben werden geprüft:** Slug, CN/O/OU (höchstens 64 Zeichen), Land (zwei Buchstaben), Algorithmus, Laufzeit (Root 1–30 Jahre, Sub-CA 1–20 Jahre, Endzertifikat 1–825 Tage) und SANs; ungültige Werte geben 400, statt still verworfen zu werden. Das Profil **Code Signing** setzt EKU CodeSigning, KeyUsage DigitalSignature und keine SANs.
- **Lokale Bereitstellung auf Port `8080` (Plain HTTP gemäss RFC 5280):**
  - `/crl/<subca-slug>.crl` (DER binär für Windows/AD/FortiGate/NetScaler)
  - `/crl/<subca-slug>.crl.pem`, `.crl.json`, `.crl.csv` sowie `/ocsp/<subca-slug>`
  - `/ca/<slug>.crt` (DER) und `/ca/<slug>.pem`: das CA-Zertifikat für die AIA-Angabe (caIssuers)
- **CRL-, OCSP- und AIA-URLs pro CA:** Standard ist die öffentliche Basis-URL (*System*, im Schnellstart der erste Schritt der internen PKI). In der CA-Tabelle lassen sich pro CA eigene URLs setzen; sie **ersetzen** den Standard für die jeweilige Liste (wer beide will, trägt beide ein). Die URLs einer Sub-CA landen in den von ihr ausgestellten Zertifikaten, die URLs der Root-CA in neuen Sub-CA-Zertifikaten. Für Sub-CA-Zertifikate setzt AutoCert OCSP nur, wenn die Root eigene OCSP-URLs hat (der eingebaute Responder signiert nicht für die passphrase-geschützte Root). Änderungen gelten nur für neu ausgestellte Zertifikate.
  - CRLs tragen die kritische `IssuingDistributionPoint`-Erweiterung (RFC 5280 §5.2.5) und werden bei Bedarf zwischengespeichert; ein Widerruf erzwingt sofort eine neue CRL (Pruning abgelaufener Einträge > 30 Tage). Optional lässt sich pro Sub-CA ein **delegierter OCSP-Responder** (`id-kp-OCSPSigning` + `id-pkix-ocsp-nocheck`, automatische 90d-Rotation durch den Scheduler) aktivieren. Die CRL-Nummer steigt streng monoton (RFC 5280 §5.2.3).
- **Geführte CRL-Publisher im WebGUI:**
  - `smb_share` (Windows SMB/UNC oder lokales Webverzeichnis)
  - `ad_ldap_cdp` (Direktes LDAPS-Update des Active Directory `cRLDistributionPoint`)
  - `sftp_scp` (DMZ-/Public-Webserver via OpenSSH)
  - `s3_blob` (S3 / MinIO / Azure Blob Storage)
  - `webhook_rest` (HMAC-SHA256 signierter JSON-Webhook)

---

## 4. Schlüsselalgorithmen: Was verstehen die Clients?

Die Auswahlfelder zeigen dazu jeweils einen Hinweis. Kurzfassung:

| Algorithmus | Einsatz | Vorsicht bei |
| :--- | :--- | :--- |
| **ECDSA P-256** | Moderner Standard, schnell; Windows ab 7 / Server 2008 R2, macOS/iOS, Android, aktuelle Browser | älteren Appliances, Druckern, IP-Telefonen, IoT, alten Java-Versionen, VMware ESXi/vCenter, älteren RADIUS/802.1X-Clients |
| **ECDSA P-384** | wie P-256, eher für CAs | wie P-256 |
| **Ed25519** | sehr schnell & modern für Linux/SSH/TLS 1.3 (Root, Sub-CA & Leaf) | älteren Windows-/Java-Clients und Microsoft-Diensten (AD, Exchange, NPS) |
| **RSA 2048** | grösste Kompatibilität | – |
| **RSA 4096** | langlebige Root-CAs | eingebetteten Geräten, die nur bis 2048 Bit können |

- Domain Controller, NPS/RADIUS und Exchange: RSA (2048 oder grösser) wählen.
- Clients müssen den Algorithmus **jedes** Zertifikats der Kette verstehen. Für die breiteste Kompatibilität die ganze Kette (Root, Sub-CA, Endzertifikat) in RSA aufbauen.
