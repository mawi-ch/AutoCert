# 03 – Öffentliche Zertifikate, DNS-01-Provider & CNAME-Delegation

## 1. Wie funktioniert ACME DNS-01 (ohne eingehende Firewall-Ports)?

Mit **ACME DNS-01** bezieht AutoCert Einzel-FQDN- und Wildcard-Zertifikate (`*.example.com`) komplett **ohne eingehende Firewall-Ports** (kein Port 80/443 aus dem Internet nötig):
1. AutoCert fragt bei der öffentlichen CA (z. B. Let's Encrypt, ZeroSSL, Google Trust Services) ein Zertifikat an.
2. Die CA verlangt einen temporären DNS-TXT-Eintrag unter `_acme-challenge.<domain>`.
3. AutoCert setzt diesen TXT-Eintrag vollautomatisch über die API des DNS-Providers und entfernt ihn nach erfolgter Prüfung wieder.

Im WebGUI unter **Öffentl. SSL & DNS-01** stehen sowohl direkte API-Treiber (DACH, Europa & Global) als auch geführte CNAME-Delegations-Vorlagen bereit.

### A. Direkte DNS-APIs
- **Als Erweiterungsmodul (Kapitel 8):** Cloudflare, Azure DNS (App-Registrierung mit Rolle *DNS Zone Contributor*), Amazon Route 53, Infomaniak, Exoscale, Hetzner, IONOS, netcup, hosttech, deSEC, DigitalOcean, GoDaddy, Gandi, Porkbun, PowerDNS und Infoblox NIOS. Der Superadmin aktiviert sie unter *Verwaltung › Erweiterungsmodule*; danach erscheinen sie in der Provider-Liste.
- **Eingebaut:** RFC 2136 mit TSIG (BIND9, Knot, PowerDNS; akzeptiert Base64 aus `tsig-keygen` direkt oder Hex, inkl. TCP-Fallback und TSIG-Antwortprüfung), signierter Webhook (erfordert Present- & Cleanup-URL) und **Windows DNS über den AutoCert-Agent** (`agent_windows_dns`). Hinweis: Windows DNS Server unterstützt kein HMAC-SHA256-TSIG (nur GSS-TSIG) – dort den AutoCert-Agent nutzen.

**Windows DNS über den Agent:** Ein Windows-Agent im internen Netz setzt den TXT-Eintrag mit dem PowerShell-Modul `DnsServer` (`Add-/Remove-DnsServerResourceRecord`) – ohne offenen Port 53 und ohne TSIG. Der Agent läuft auf einem DNS-Server oder einem Server mit den RSAT-DNS-Tools; empfohlen sind delegierte Schreibrechte nur auf `_acme-challenge` (statt der breit berechtigten Gruppe `DnsAdmins`). Felder: Agent-ID (aus *Systeme › Agenten*), Zone und optional der DNS-Server (leer = lokal). AutoCert wartet höchstens 2 Minuten auf die Quittung des Agents.

---

## 2. Was ist CNAME-Delegation und warum ist sie so sicher?

Viele Webhoster bieten im Standard-Kundenpanel **keine API** für automatische TXT-Einträge an — oder ein API-Key würde Vollzugriff auf alle DNS-Records (inkl. `MX`, `A`, `SPF`) deiner Hauptdomain geben.

```diagram dns01-cname
 example.org (Hoster, ohne API)          acme-auth.example.com (Challenge-Zone mit API)
 _acme-challenge.app  --- CNAME --->      _acme-challenge.app.example.org   TXT "…"
        ^                                         ^
        | 3. CA fragt und folgt dem CNAME          | 1. AutoCert setzt den TXT über die API
 [Öffentliche CA]  <--- 2. Bestellung ---  [AutoCert]
```

Die Lösung ist ein **einmaliger CNAME-Eintrag** auf deiner Hauptdomain (`example.org`):
1. Du legst bei einem API-fähigen Provider (z. B. **Cloudflare**, **Hetzner**, **Infomaniak** oder **Exoscale**) eine kleine, isolierte **Challenge-Zone** an (z. B. `acme-auth.example.com`).
2. In AutoCert hinterlegst du die API-Zugangsdaten **nur für diese Challenge-Zone** (`acme-auth.example.com`). Deine produktive Hauptdomain bleibt komplett unangetastet!
3. Im Panel deines Hosters setzt du einmalig folgenden CNAME-Record:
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
  - **DNSSEC:** ob der Resolver die Antwort validiert hat (AD-Bit); ein `SERVFAIL` wegen defektem DNSSEC wird sofort als Fehler gemeldet, weil öffentliche CAs dann nicht ausstellen.
  - **Nameserver:** AutoCert fragt jeden autoritativen Nameserver nach der SOA-Seriennummer. Weichen sie ab, ist eine Änderung (auch der `_acme-challenge`-TXT) noch nicht überall angekommen.
- **Vor jeder öffentlichen Bestellung** prüft AutoCert CAA und bricht mit einer verständlichen Meldung ab, wenn der Eintrag die CA verbietet – statt mit einem Fehler der CA.
- **Täglich** prüft der Scheduler die Namen aller öffentlichen Zertifikate. Verbietet CAA die CA, gibt es einen Alarm, der sich nach der Korrektur selbst auflöst.
- Abgefragt wird über den DNS-Server aus *System*: bei Split-DNS über den „DNS-Server pro Zone“, sonst „DNS-Server für dns-01-Prüfungen“, sonst über den des Systems.
- **Tipps:** CAA mit `accounturi=<Konto-URL>` an das eigene ACME-Konto binden; `issuewild ";"` verbietet Wildcards; DNSSEC erst aktivieren, wenn der DNS-Provider es sauber unterstützt – ein kaputtes DNSSEC (SERVFAIL) blockiert jede Ausstellung.

---

## 5. Bestellung nachverfolgen, DNS-01-Testlauf, häufige Fehler

- **Geführt bestellen:** *Zertifikate › Neues Zertifikat › Öffentlich bestellen* führt durch Namen, Prüfung, Bestellung und Ausrollen (siehe Kapitel 4, Abschnitt 2); das Formular unter *Zertifizierungsstellen › Öffentlich* bietet zusätzlich ACME-Profile.
- **Bestellung als Hintergrund-Job:** Eine Bestellung läuft unabhängig vom Browser weiter (`POST /api/v1/certificates/public` antwortet sofort mit `202 {"job_id": …}`). Das WebGUI zeigt jeden Schritt live: Verzeichnis, CAA, ACME-Konto, Order, TXT gesetzt, Warten auf die Nameserver, Challenge, Validierung, Ausstellung, Aufräumen. Schlägt die Validierung fehl, steht die **Begründung der CA** im Log (z. B. „No TXT record found at _acme-challenge.www.example.ch“). Dieselben Schritte stehen im Server-Log (`[ACME] …`). Status abfragen: `GET /api/v1/acme-jobs/{id}`.
- **Verlauf:** Unter dem Bestellformular stehen die letzten 20 Bestellungen und DNS-Tests des Mandanten mit ihrem Schrittverlauf (bis zum Neustart des Servers; dauerhaft bleiben die Audit-Einträge).
- **Propagation:** Vor dem Auslösen der Challenge fragt AutoCert **jeden autoritativen Nameserver** der Zone direkt nach dem TXT und wartet, bis alle ihn liefern (höchstens die Propagationszeit des Providers, Standard 90 s). Fehlt er danach noch, bricht AutoCert mit den fehlenden Nameservern ab, statt die CA scheitern zu lassen.
- **DNS-Provider bearbeiten und testen:** Mit dem Stift neben einem Provider lassen sich Name, Challenge-Zone (Alias) und Propagationszeit ändern. **„DNS-01 testen“** setzt einen zufälligen TXT für einen Namen, wartet auf alle Nameserver und löscht ihn wieder – ohne CA. So fallen falsche API-Rechte, eine falsche Zone oder ein fehlender CNAME vor der Bestellung auf.
- **Häufige Fehler:**
  - *Challenge-Zone ohne Punkt* (z. B. `admin`): meist vom Browser eingefüllt. Der TXT landet dann unter `_acme-challenge.<name>.admin`, wo die CA nie nachsieht. AutoCert lehnt solche Werte jetzt ab; bestehende Provider über den Stift korrigieren (Feld leeren).
  - *Challenge-Zone ohne CNAME:* Ist eine Zone gesetzt, prüft AutoCert vor der Bestellung, ob `_acme-challenge.<name>` per CNAME dorthin zeigt, und bricht sonst mit dem erwarteten Eintrag ab.
  - *Wildcard und Name derselben Ebene* (`*.example.ch` + `www.example.ch`): Let's Encrypt lehnt die Order ab, weil der Wildcard den Namen schon abdeckt. AutoCert meldet das sofort (400); den Einzelnamen weglassen. Die Domain selbst (`example.ch`) deckt der Wildcard nicht ab.

---

## 6. Public ACME 2026+ (47-Tage-/6-Tage-Bereitschaft, ARI, Profiles & Widerruf)

- **Mehrere ACME-Konten & Proxy-EAB-Tokens:** Pro Mandant lassen sich beliebig viele öffentliche ACME-Konten (z. B. Let's Encrypt Staging, Let's Encrypt Production, ZeroSSL, GTS) anlegen. Über den **Public-ACME-Proxy** kannst du pro DNS-Provider mehrere EAB-Tokens vergeben – und jedem Token optional ein **eigenes öffentliches ACME-Konto** zuweisen (`acme_account_id`), sodass Testserver über denselben Cloudflare-/DNS-Provider automatisch auf Let's Encrypt Staging laufen und Produktionsserver auf Production.
- **ACME Profiles (`meta.profiles`):** Unterstützte CAs (z. B. Let's Encrypt mit `shortlived` / `tlsserver`) liefern ihre Profile im Directory; bei der Bestellung wählst du das gewünschte Profil aus.
- **ACME Renewal Information (ARI, RFC 9773):** Der Scheduler fragt regelmässig den `renewalInfo`-Endpunkt der CA ab und plant Erneuerungen automatisch in ein zufällig gestreutes Zeitfenster (`suggestedWindow`), inklusive `replaces`-Feld beim Folgeauftrag und Hinweis im Zertifikatsdetail.
- **Proportionale Laufzeitschwellen & Exponentielles Backoff:** Für kurze Laufzeiten (z. B. 47 Tage oder 6 Tage) skalieren Warn- und Kritisch-Schwellen proportional mit (`min(21d, Laufzeit/3)` bzw. `min(7d, Laufzeit/6)`). Bei Fehlern bremst exponentielles Backoff (`15m → 1h → 4h → 12h`, unter Beachtung von `Retry-After`).
- **Domain-Einschränkung pro DNS-Provider (`allowed_domains`):** Schränkt einen DNS-Provider im Mandanten auf bestimmte Zonen/Muster ein.
- **Echter Widerruf (RFC 8555 §7.6):** Ein Klick auf *Widerrufen* sperrt öffentliche ACME-Zertifikate zuerst direkt bei der öffentlichen CA (`revokeCert`, Fail-Closed) und erst nach Bestätigung im lokalen Bestand.

## 7. dns-persist-01: einmal setzen statt pro Bestellung

Mit dns-persist-01 (Entwurf `draft-ietf-acme-dns-persist`) beweist ein **dauerhafter** TXT-Eintrag unter `_validation-persist.<domain>` die Kontrolle über die Domain. AutoCert braucht dann keinen Schreibzugriff mehr auf den DNS. Stand Dezember 2026: Google Trust Services bietet es produktiv an, Let's Encrypt erst in Staging.

- Bietet die CA bei einer Bestellung dns-persist-01 an und fehlt der Eintrag, läuft die Bestellung wie gewohnt über dns-01. Im Bestell-Log steht dann der Eintrag, den du **einmal** setzt – bei Wildcards mit `policy=wildcard`, der dann auch alle Subdomains abdeckt.
- Ist der Eintrag vorhanden, nutzt AutoCert ihn und setzt keinen TXT-Eintrag mehr.
- Die Version erkennt AutoCert am Challenge-Objekt: ab Entwurf -02 (`issuerDomainNames`) enthält `accounturi` einen Hash aus Domain, Kontoschlüssel und Konto-URL, bei -01 (`issuer-domain-names`) die Konto-URL selbst. Ein Wechsel des ACME-Kontos oder seines Schlüssels braucht deshalb einen neuen Eintrag.
