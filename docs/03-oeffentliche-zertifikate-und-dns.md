# 03 – Öffentliche Zertifikate, DNS-01 & Sichere CNAME-Delegation

## 1. Warum DNS-01 mit CNAME-Delegation?

Klassische `HTTP-01`-Validierungen erfordern eine eingehende Port-80-Freischaltung auf der Firewall und unterstützen **keine Wildcard-Zertifikate** (`*.firma.ch`). Mit **ACME DNS-01** kommuniziert AutoCert ausschliesslich **ausgehend per HTTPS (TCP 443)** mit der CA und der DNS-API.

### Sicherheitsproblem direkter DNS-API-Schlüssel
Ein API-Token mit Schreibrechten auf die produktive Hauptzone `firma.ch` könnte im Kompromittierungsfall MX- oder A-Records manipulieren.

### Lösung in AutoCert: Isolierte CNAME-Challenge-Zone (`challenge_alias_domain`)
1. Sie richten einmalig eine dedizierte, unkritische Subzone ein (z. B. `acme-auth.msp-pki.ch`), auf die **nur** AutoCert API-Zugriff hat.
2. In der produktiven Kundenzone `kunde.ch` wird **einmalig** ein statischer CNAME-Eintrag hinterlegt:
   ```dns
   _acme-challenge.kunde.ch.  3600  IN  CNAME  _acme-challenge.kunde.ch.acme-auth.msp-pki.ch.
   ```
3. In AutoCert hinterlegen Sie beim DNS-Provider `challenge_alias_domain = "acme-auth.msp-pki.ch"`.
4. Bei jeder Ausstellung und Erneuerung für `kunde.ch` oder `*.kunde.ch` schreibt AutoCert den TXT-Wert ausschliesslich in `acme-auth.msp-pki.ch`. **AutoCert besitzt keinerlei Zugriff auf die produktive DNS-Zone des Kunden!**

---

## 2. Unterstützte Öffentliche ACME-CAs (inkl. EAB)

| CA / Anbieter | Directory URL | EAB erforderlich? |
| :--- | :--- | :--- |
| **Let's Encrypt (Prod)** | `https://acme-v02.api.letsencrypt.org/directory` | Nein (kostenlos) |
| **Let's Encrypt (Staging)** | `https://acme-staging-v02.api.letsencrypt.org/directory` | Nein (Testbetrieb) |
| **ZeroSSL** | `https://acme.zerossl.com/v2/DV90` | Ja (`KID` + `HMAC`) |
| **Google Trust Services** | `https://dv.acme-v02.api.pki.goog/directory` | Ja (`KID` + `HMAC`) |
| **Sectigo / DigiCert / SwissSign** | Gemäss Enterprise-Vertrag | Ja (ACME + `HS256` EAB) |

---

## 3. Konfigurationsformate der DNS-01 Provider

- **Cloudflare (`cloudflare`):** `{"api_token":"<Scoped-Zone-DNS-Edit-Token>","zone_id":"<Zone-ID>"}`
- **Hetzner (`hetzner`):** `{"api_token":"<Token>","zone_id":"<ID>","zone_name":"acme-auth.msp.ch"}`
- **Microsoft Azure DNS (`azure`):** `{"subscription_id":"...","resource_group":"...","zone_name":"...","bearer_token":"..."}`
- **PowerDNS / Infoblox (`powerdns`):** `{"server_url":"https://ns1.intern:8081","zone":"acme-auth.ch","api_key":"..."}`
- **RFC 2136 Dynamic DNS (`rfc2136`):** `{"nameserver":"10.0.0.53:53","zone":"acme-auth.ch","tsig_key_name":"acme-key.","tsig_secret_hex":"..."}`
- **Generischer Signierter Webhook (`webhook`):** `{"present_url":"https://...","cleanup_url":"https://...","hmac_secret":"..."}`
