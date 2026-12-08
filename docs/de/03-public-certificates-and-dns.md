# Öffentliche Zertifikate, DNS-01 Provider & CNAME-Delegation

## 1. Wie funktioniert ACME DNS-01 (ohne eingehende Firewall-Ports)?

Mit **ACME DNS-01** bezieht AutoCert Einzel-FQDN- und Wildcard-Zertifikate (`*.example.com`) komplett **ohne eingehende Firewall-Ports** (kein Port 80/443 aus dem Internet nötig):
1. AutoCert fragt bei der öffentlichen CA (z. B. Let's Encrypt, ZeroSSL, Google Trust Services) ein Zertifikat an.
2. Die CA verlangt einen temporären DNS-TXT-Eintrag unter `_acme-challenge.<domain>`.
3. AutoCert setzt diesen TXT-Eintrag vollautomatisch über die API des DNS-Providers und entfernt ihn nach erfolgter Prüfung wieder.

Im WebGUI unter **Öffentl. SSL & DNS-01** stehen sowohl direkte API-Treiber (DACH, Europa & Global) als auch geführte CNAME-Delegations-Vorlagen bereit.

### A. Direkte Native DNS-REST-APIs
- **Cloudflare (`cloudflare`):** Globaler DNS-Provider mit Scoped Zone API Token (`Zone:DNS:Edit`).
- **Microsoft Azure DNS (`azure_dns`):** Service Principal / Managed Identity mit Berechtigung *DNS Zone Contributor*.
- **Hetzner DNS (`hetzner`) / IONOS (`ionos`) / netcup (`netcup`):** Verbreitete Provider im deutschsprachigen Raum.
- **Infomaniak DNS (`infomaniak`) / Exoscale (`exoscale`):** Europäische/Schweizer Cloud-DNS-APIs (`EXO2-HMAC-SHA256`, `api.infomaniak.com`).
- **PowerDNS / Infoblox / RFC 2136 TSIG (BIND9 / Windows DNS) / Signierter Webhook:** Für eigene Nameserver und Enterprise-DNS.

---

## 2. Was ist CNAME-Delegation und warum ist sie so sicher?

Viele Webhoster bieten im Standard-Kundenpanel **keine API** für automatische TXT-Einträge an — oder ein API-Key würde Vollzugriff auf alle DNS-Records (inkl. `MX`, `A`, `SPF`) Ihrer Hauptdomain geben.

Die Lösung ist ein **einmaliger CNAME-Eintrag** auf Ihrer Hauptdomain (`example.org`):
1. Sie legen bei einem API-fähigen Provider (z. B. **Cloudflare**, **Hetzner**, **Infomaniak** oder **Exoscale**) eine kleine, isolierte **Challenge-Zone** an (z. B. `acme-auth.example.com`).
2. In AutoCert hinterlegen Sie die API-Zugangsdaten **nur für diese Challenge-Zone** (`acme-auth.example.com`). Ihre produktive Hauptdomain bleibt komplett unangetastet!
3. Im Panel Ihres Hosters setzen Sie einmalig folgenden CNAME-Record:
   ```dns
   _acme-challenge.app.example.org.  600  IN  CNAME  _acme-challenge.app.example.org.acme-auth.example.com.
   ```
   *(Für Wildcard-Zertifikate `*.example.org` lautet der Eintrag `_acme-challenge.example.org.` → `_acme-challenge.example.org.acme-auth.example.com.`)*
4. Wenn Let's Encrypt später `_acme-challenge.app.example.org` abfragt, folgt der DNS-Resolver automatisch dem CNAME nach `acme-auth.example.com` und liest dort den von AutoCert gesetzten TXT-Wert aus.
5. Mit **„DNS / CNAME jetzt live prüfen“** validiert AutoCert sofort im öffentlichen DNS, ob die Weiterleitung aktiv ist.

---

## 3. Unterstützte Öffentliche ACME-CAs (inkl. EAB)

| CA / Vorlage im WebGUI | Directory URL | EAB |
| :--- | :--- | :--- |
| **Let's Encrypt – Staging** | `https://acme-staging-v02.api.letsencrypt.org/directory` | Nein (ideal für Tests ohne Rate-Limits) |
| **Let's Encrypt – Production** | `https://acme-v02.api.letsencrypt.org/directory` | Nein (kostenlos, 90 Tage) |
| **ZeroSSL** | `https://acme.zerossl.com/v2/DV90` | Ja (`KID` + `HMAC`) |
| **Google Trust Services** | `https://dv.acme-v02.api.pki.goog/directory` | Ja (`KID` + `HMAC`) |
| **DigiCert / Sectigo / SwissSign** | Frei konfigurierbare Enterprise-Directory-URL | Ja (`HS256` EAB) |

---

## 4. DNS prüfen: CAA, DNSSEC und Nameserver

- **Beim Bestellen** zeigt „DNS prüfen“ unter den Namen eine Ampel (`POST /api/v1/dns-check`):
  - **CAA (RFC 8659):** AutoCert sucht das massgebliche CAA-RRset (erst der Name, dann die Elternebenen) und prüft, ob die CA des gewählten ACME-Kontos ausstellen darf – `issue`, bei Wildcards `issuewild`, dazu der Parameter `validationmethods`. Fehlt CAA, schlägt AutoCert einen Eintrag vor, z. B. `example.com. CAA 0 issue "letsencrypt.org; validationmethods=dns-01"`. Die CA-Kennung kommt aus dem ACME-Verzeichnis (`caaIdentities`) oder einer Liste bekannter CAs.
  - **DNSSEC:** ob der Resolver die Antwort validiert hat (AD-Bit). Das sagt nur mit einem validierenden Resolver etwas aus und ist deshalb höchstens eine Warnung.
  - **Nameserver:** AutoCert fragt jeden autoritativen Nameserver nach der SOA-Seriennummer. Weichen sie ab, ist eine Änderung (auch der `_acme-challenge`-TXT) noch nicht überall angekommen.
- **Vor jeder öffentlichen Bestellung** prüft AutoCert CAA und bricht mit einer verständlichen Meldung ab, wenn der Eintrag die CA verbietet – statt mit einem Fehler der CA.
- **Täglich** prüft der Scheduler die Namen aller öffentlichen Zertifikate. Verbietet CAA die CA, gibt es einen Alarm, der sich nach der Korrektur selbst auflöst.
- Abgefragt wird über den DNS-Server aus *System* („DNS-Server für ACME-Prüfungen“), sonst über den des Systems.
- **Tipps:** CAA mit `accounturi=<Konto-URL>` an das eigene ACME-Konto binden; `issuewild ";"` verbietet Wildcards; DNSSEC erst aktivieren, wenn der DNS-Provider es sauber unterstützt – ein kaputtes DNSSEC (SERVFAIL) blockiert jede Ausstellung.
