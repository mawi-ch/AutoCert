# 04 – Interne PKI, Zertifikatsspeicher (`.pfx`), ACME-EAB & Sperrlisten

## 1. Zweistufige CA-Hierarchie & Anbindung an Offline-Root-CAs (XCA / OpenSSL / AD CS)

```diagram pki-hierarchy
[Root-CA]  Passphrase, im Normalbetrieb gesperrt
   ├── [Sub-CA Server]  ──> Server-, Client-, DC-Zertifikate (ACME, EST, Oberfläche)
   └── [Sub-CA Geräte]  ──> …
Sperrinformationen: http://<autocert>:8080/crl/<sub-ca>.crl · /ocsp/<sub-ca> · /ca/<slug>.pem
```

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

**Neues Zertifikat Schritt für Schritt:** *Zertifikate › Neues Zertifikat* (oder *Neu* oben rechts) führt in vier Schritten zum Zertifikat: Quelle (intern, öffentlich oder Import), Namen, Ausstellen bzw. Bestellen, Ausrollen auf angebundene Systeme. Schon beim Eintippen prüft der Ablauf die Namen gegen die Namensbeschränkungen der Sub-CA (RFC 5280, 4.2.1.10) bzw. die freigegebenen Domains des DNS-Providers und – bei öffentlichen Zertifikaten – auf Wunsch CAA, DNSSEC und Nameserver. CSR-Signatur, IP-Adressen, Subject-Felder und ACME-Profile bleiben im vollständigen Formular unter *Zertifizierungsstellen › Intern* bzw. *› Öffentlich*.

Unter **Zertifikate** stehen für alle Zertifikate folgende Funktionen bereit:
- **Öffentlicher PEM-Download:** Einzelzertifikat (`.crt`) und vollständige Kette (`fullchain.pem`).
- **Passwortgeschützter PKCS#12 (`.pfx`) & PEM-Key-Export:** Erfordert ein Schutzpasswort (mindestens 12 Zeichen, 100'000 PBKDF2-Iterationen) und die eigene Berechtigung `certs:export_key` (Rollen `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; ein `DeployOperator` darf auf bestehende Ziele ausrollen, aber weder Schlüssel herunterladen noch Ziele anlegen, da ein neues Ziel bestimmt, wohin der Schlüssel geht). Daneben stehen `.cer`, `.chain.pem` und `.p7b` (PKCS#7) zur Verfügung. Jeder Schlüssel-Export – und jeder abgelehnte Versuch – wird unveränderlich als `cert.private_key_exported` bzw. `cert.private_key_export_denied` in der SHA-256-Audit-Hashkette protokolliert.
- **Import bestehender Zertifikate:** Vorhandene `.pfx`/`.p12`-Dateien oder PEM-Paare können per Datei-Upload in den Tresor geladen werden (inkl. kryptografischer Prüfung, ob Private Key und Public Key zusammenpassen).
- **API-Antworten enthalten nie versiegelte Geheimnisse:** Private Keys, Zugangsdaten und Mandanten-Schlüssel werden von keinem Listen- oder Detail-Endpunkt ausgeliefert.

---

## 3. Interner ACME-Server (`:8444`) & Sperrlisten (`:8080` + 5 CRL-Publisher)

- **Interner ACME mit EAB-Policies:** Erlaubt Synology DSM, Windows (`win-acme`) und Linux (`certbot`) den automatischen Bezug interner Zertifikate – dank `allow_preauthorized` auch ohne geöffneten Port 80 auf dem System. EAB-Tokens lassen sich jederzeit im Reiter *EAB-Tokens* einsehen und sperren.
- **Zugang ohne EAB (optional, pro Quelle):** Unter *Geräte & Clients* lässt sich pro Sub-CA und pro Public-Proxy (DNS-Provider) „EAB verlangen“ abschalten. Dann sind Konten ohne EAB erlaubt – aber nur aus den angegebenen Quell-Netzen (CIDR) und nur für die angegebenen Domains; beides ist Pflicht. Intern müssen solche Konten jeden Namen per `http-01` (Port 80 auf dem Ziel) oder `dns-01` beweisen, Wildcards per `dns-01`; Systeme, die keine Challenge erfüllen können, brauchen ein EAB-Token mit `allow_preauthorized`. Beim Public-Proxy prüft die öffentliche CA per DNS-01. Standard bleibt „EAB verlangen“.
- **Sicherheit der Konten & RFC-8555-Endpunkte:** Jede ACME-Anfrage ist per JWS mit dem Kontoschlüssel signiert (ES256/ES384/EdDSA/RS256/PS256), jede Nonce gilt einmal, ein Konto gilt nur für die Sub-CA bzw. den Proxy, unter dem es angelegt wurde. EAB-Tokens binden sich an den ersten Konto-Thumbprint und unterstützen `allow_wildcards`, Laufzeit sowie Stunden-Quota. Der interne ACME-Server unterstützt ausserdem **`revokeCert`** (§7.6, per Konto-`kid` oder Zertifikats-`jwk` mit sofortiger CRL-Aktualisierung) und **`keyChange`** (§7.3.5). Widerruf oder Ablauf eines EAB-Tokens wirken sofort.
- **Challenges:** `http-01` (Weiterleitungen nur auf http/https an Port 80/443, höchstens 10) und `dns-01` (TXT `_acme-challenge.<name>`, abgefragt über den DNS-Server aus *System*, sonst den des Systems). `tls-alpn-01` (RFC 8737: TLS-Verbindung auf Port 443 mit SNI und ALPN `acme-tls/1`; das Zertifikat muss genau den Namen und die kritische acmeIdentifier-Erweiterung tragen). Wildcards nur per `dns-01`. Anleitungen für win-acme, certbot, acme.sh, Caddy und FortiGate: Abschnitt 5.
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

### dns-persist-01

Der interne ACME-Server bietet dns-persist-01 nach `draft-ietf-acme-dns-persist-03` an, sofern seine Adresse ein Domainname ist (keine IP-Adresse): Issuer-Name ist der Host der Server-URL, `accountHashPrefix` steht im Directory (`meta`). Geprüft wird bei jedem Versuch frisch im DNS: Issuer exakt, `accounturi` als Hash über den aktuellen und alle früheren Kontoschlüssel (nach `keyChange`), `policy=wildcard` für Wildcards und für `ancestorDomain`, `persistUntil`. Eine Bestellung gilt nicht länger als `persistUntil`. Nicht unterstützt: IP-Identifier (`_ip-validation-persist`) und Just-in-Time-Validierung.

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

---

<a id="acme-clients"></a>

## 5. Andere ACME-Clients an AutoCert anbinden

AutoCert bietet zwei Arten von ACME-Verzeichnissen auf Port `8444`:

| Zweck | Directory-URL | Challenge |
| :--- | :--- | :--- |
| Interne Zertifikate einer Sub-CA | `https://<autocert>:8444/acme/<subca-slug>/directory` | `http-01`, `dns-01` oder `tls-alpn-01`; mit EAB-Token `allow_preauthorized` keine |
| Öffentliche Zertifikate (Public-ACME-Proxy) | `https://<autocert>:8444/acme/public/<dns-provider-id>/directory` | keine: AutoCert macht DNS-01 bei der öffentlichen CA |

Gemeinsam für alle Clients:

- **Vertrauen:** Der Client muss dem TLS-Zertifikat von Port `8444` vertrauen. Bei der internen CA braucht er zusätzlich die Root-CA (`http://<autocert>:8080/ca/<slug>.pem`), damit er die ausgestellte Kette prüfen kann.
- **EAB:** Key-ID und HMAC-Schlüssel stammen aus *Geräte & Clients › EAB-Tokens*. Ohne EAB geht es nur mit „Zugang ohne EAB“ für die Quelle, beschränkt auf Netze und Domains.
- **Erneuern:** Die interne CA nennt im Directory `renewalInfo` (ARI, RFC 9773). Clients mit ARI-Unterstützung (z. B. Caddy/certmagic und aktuelle Versionen von certbot und win-acme) erneuern dann selbst im empfohlenen Fenster, nach einem Widerruf sofort. Andere erneuern nach ihrem eigenen Zeitplan.

### So läuft eine Bestellung

```diagram acme-client
Client                                   AutoCert :8444
 1. Directory laden          ─────────>  URLs, Nonce, renewalInfo
 2. Konto anlegen (+ EAB)    ─────────>  Konto an Sub-CA bzw. Proxy gebunden
 3. Bestellung (Namen)       ─────────>  Namen gegen Token bzw. Quelle prüfen
 4. Challenge erfüllen       ─────────>  http-01 / dns-01 / tls-alpn-01 prüfen
    (entfällt bei allow_preauthorized und beim Public-Proxy)
 5. Finalize (CSR)           ─────────>  Sub-CA stellt aus  |  Proxy: öffentliche CA per DNS-01
 6. Zertifikat laden         <─────────  Kette
```

Der Client erzeugt seinen Schlüssel selbst; der private Schlüssel verlässt das System nie. AutoCert sieht nur den CSR. Ein Konto gilt nur für die Sub-CA bzw. den Proxy, unter dem es angelegt wurde; pro Konto sind standardmässig höchstens 60 Zertifikate pro Stunde möglich (beim EAB-Token einstellbar).

### Grenzen des Public-ACME-Proxys

- **Kein Widerruf über ACME:** `revokeCert` am Proxy lehnt AutoCert ab. Öffentliche Zertifikate sperrst du in der Oberfläche (*Zertifikate*, Detail).
- **Kein ARI vom Proxy:** Das Erneuerungsfenster bestimmt die öffentliche CA; AutoCert selbst erneuert nach ARI (Kapitel 3), der Client nach seinem eigenen Zeitplan.
- **Limits der CA gelten:** Jede Bestellung über den Proxy zählt bei der öffentlichen CA (z. B. Let's Encrypt: Zertifikate pro Domain und Woche). Clients nicht zu häufig neu bestellen lassen.
- **Nur Namen des DNS-Providers:** Bestellbar sind nur Namen in den Domains, die beim DNS-Provider freigegeben sind.

### Häufige Fehler

| Meldung des Clients | Ursache | Abhilfe |
| :--- | :--- | :--- |
| `certificate verify failed`, `unknown authority` | Client vertraut dem Zertifikat von `:8444` nicht | ausstellende CA bzw. Root ins Vertrauen des Clients importieren |
| `externalAccountRequired` | Quelle verlangt EAB, Client sendet keins | EAB-Token anlegen und mitgeben, oder „Zugang ohne EAB“ für Netz und Domains |
| `rejectedIdentifier` … `not allowed by the policy` | Name passt nicht zum Token bzw. zur Quelle | Domain-Muster unter *Geräte & Clients* prüfen |
| `unauthorized` … `source IP is not allowed` | Quell-IP nicht in den Netzen des Tokens bzw. der Quelle | Netze unter *Geräte & Clients* prüfen |
| `rateLimited` | Kontingent pro Stunde erreicht | warten oder Quota des Tokens erhöhen |
| Challenge `invalid` | AutoCert erreicht Port 80/443 nicht bzw. findet den TXT nicht | Firewall vom AutoCert-Server zum Client, DNS-Server pro Zone (Abschnitt 3) |
| `connection refused` / Timeout | Port `8444` gesperrt oder IP-Allowlist | Firewall und Allowlist von `8444` unter *System* |

### win-acme (Windows, IIS)

```powershell
wacs.exe --baseuri https://autocert.example.ch:8444/acme/corp-subca/directory `
  --eab-key-identifier <kid> --eab-key <hmac> `
  --source manual --host www.corp.example.ch --installation iis --installationsiteid <site-id>
```

Damit sind auch IIS-Server ohne AutoCert-Agent abgedeckt. Mit einem Token mit `allow_preauthorized` braucht win-acme keinen offenen Port 80.

### certbot und acme.sh (Linux)

```bash
certbot certonly --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> --standalone -d www.corp.example.ch

acme.sh --register-account --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> -m pki@example.ch
acme.sh --issue --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  -d www.corp.example.ch --dns dns_nsupdate
```

certbot liest das CA-Bundle für Port `8444` aus `REQUESTS_CA_BUNDLE`, acme.sh aus `--ca-bundle`.

### Caddy / certmagic

```caddyfile
{
	acme_ca https://autocert.example.ch:8444/acme/corp-subca/directory
	acme_ca_root /etc/caddy/autocert-root.pem
	acme_eab {
		key_id <kid>
		mac_key <hmac>
	}
}
```

### FortiGate (FortiOS 7.4 / 7.6)

Der eingebaute ACME-Client der FortiGate löst `tls-alpn-01` auf Port 443 und weicht auf `http-01` an Port 80 aus. Für **öffentliche Zertifikate** ist der Public-ACME-Proxy am einfachsten: Er verlangt keine Challenge von der FortiGate. Für **interne Zertifikate** zeigt `acme-ca-url` auf `https://<autocert>:8444/acme/<subca-slug>/directory`; AutoCert prüft dann per `tls-alpn-01` auf Port 443 der FortiGate, der Name muss also auf ihre Adresse auflösen und Port 443 von AutoCert aus erreichbar sein.

```
config vpn certificate local
    edit "fw-acme"
        set enroll-protocol acme2
        set acme-ca-url "https://autocert.example.ch:8444/acme/public/<dns-provider-id>/directory"
        set acme-domain "fw.example.ch"
        set acme-email "pki@example.ch"
    next
end
```

- **FortiOS 7.4** kennt kein EAB: Schalte für den Proxy „Zugang ohne EAB“ ein, beschränkt auf die Adresse der FortiGate und ihren Namen.
- **FortiOS ab 7.6.3** unterstützt EAB: Lege ein EAB-Token für den Proxy an. In einzelnen 7.6-Builds sind Fehler mit dem HMAC gemeldet; prüfe die Release Notes deines Builds.
- Die FortiGate muss dem TLS-Zertifikat von Port `8444` vertrauen: Importiere die ausstellende CA als *Remote CA Certificate*.
- Pro Zertifikat bestellt die FortiGate einen Namen.

## 6. EST für Geräte (RFC 7030)

Switches, Access Points, Drucker und andere Netzwerkgeräte, die kein ACME können, holen ihr Zertifikat oft über EST (*Enrollment over Secure Transport*). AutoCert bietet EST auf dem TLS-Listener `:8444` an.

1. Unter **Geräte & Clients → EST für Geräte** ein Profil anlegen: Bezeichnung (wird Teil der URL), ausstellende Sub-CA, Gültigkeit (höchstens 397 Tage) und erlaubte Domains (gleiche Muster wie bei EAB).
2. AutoCert zeigt URL, Benutzer und ein erzeugtes Passwort **einmal** an. Gespeichert wird nur ein Hash des Passworts.
3. Im Gerät eintragen:
   - EST-Server: `https://<server>:8444/.well-known/est/<bezeichnung>/`
   - Benutzer und Passwort (HTTP Basic)
   - Vertrauensanker: die Root-CA, oder das Gerät holt die Kette über `cacerts`.

| Pfad | Zweck |
| :--- | :--- |
| `GET …/cacerts` | Kette der ausstellenden Sub-CA (ohne Anmeldung, RFC 7030 §4.1) |
| `GET …/csrattrs` | Keine Vorgaben für die Anfrage: Antwort 204 (§4.5.2) |
| `POST …/simpleenroll` | Neues Zertifikat aus einer PKCS#10-Anfrage (§4.2.1) |
| `POST …/simplereenroll` | Erneuerung (§4.2.2): nur mit denselben Namen wie ein noch gültiges Zertifikat dieses Profils |

**Erneuern ohne Passwort:** Bei `simplereenroll` darf sich das Gerät mit seinem aktuellen Zertifikat per TLS-Client-Authentisierung anmelden (§3.3.2). AutoCert akzeptiert es nur, wenn es von der Sub-CA des Profils stammt, gültig und nicht widerrufen ist und von genau diesem Profil ausgestellt wurde; es darf nur seine eigenen Namen erneuern. So brauchst du das Passwort nur beim ersten Einrichten und kannst es später wechseln, ohne dass Erneuerungen scheitern. Ohne Zertifikat gilt weiter Benutzer und Passwort.

Regeln: Die Anfrage darf nur DNS-Namen enthalten (keine IP-Adressen, E-Mail-Adressen oder Wildcards), jeder Name muss zu den erlaubten Domains passen, und die Grenzen der Sub-CA (Name Constraints, maximale Gültigkeit) gelten. Pro Profil wählst du die Zertifikatsart: TLS-Server (HTTPS-Verwaltung), Client für 802.1X/EAP-TLS (Drucker, Access Points, Telefone melden sich damit am RADIUS-Server an) oder beides. Der Besitzer ist `est:<bezeichnung>`. Fehlversuche bei der Anmeldung sperren die Quelle wie beim Login. Jede Ausstellung steht im Audit-Log (`est.enrolled`).

Nicht unterstützt: serverseitige Schlüsselerzeugung (`serverkeygen`) und Full CMC.
