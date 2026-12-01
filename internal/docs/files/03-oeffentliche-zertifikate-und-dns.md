# 03 – Öffentliche Zertifikate, Schweizer DNS-Templates & CNAME-Delegation

## 1. Schweizer (CH) & DACH DNS-01 Strategie

Mit **ACME DNS-01** bezieht AutoCert Einzel-FQDN- und Wildcard-Zertifikate (`*.firma.ch`) komplett **ohne eingehende Firewall-Ports**. Im WebGUI unter **Öffentl. ACME & CH-DNS** stehen fertige Vorlagen bereit:

### A. Direkte Native Schweizer & DACH DNS-REST-APIs
- 🇨🇭 **Infomaniak DNS (`infomaniak`):** Offizielle REST-API v2 (`https://api.infomaniak.com/2/zones/{zone_name}/records`) mit Scoped Bearer Token (`domain` / `dns:read`, `dns:write`).
- 🇨🇭 **Exoscale Cloud DNS (`exoscale`):** Schweizer Rechenzentren Zürich (`api-ch-dk-2.exoscale.com`) & Genf (`api-ch-gva-2.exoscale.com`) signiert per `EXO2-HMAC-SHA256`.
- 🌍 **DACH & International:** **Cloudflare (v4)**, **Microsoft Azure DNS**, **Hetzner DNS**, **IONOS DNS v1**, **netcup CCP JSON-API**, **PowerDNS / Infoblox**, **RFC 2136 Dynamic DNS mit TSIG (Windows DNS / BIND9)** sowie **Signierter Webhook**.

### B. Geführte Schweizer CNAME-Delegations-Vorlagen
Viele Schweizer Webhoster bieten im Standard-Kundenpanel keine isolierte ACME-TXT-API ohne Herausgabe des Hauptlogins an. Über das **CNAME-Delegations-Verfahren** bleibt die Hauptzone zu 100 % geschützt:
1. Sie verwalten eine eigene kleine Challenge-Zone (z. B. `acme-auth.mawi.ch`) bei **Infomaniak**, **Exoscale** oder **Cloudflare**.
2. Im WebGUI wählen Sie die passende Schweizer Vorlage (**Hostpoint Control Panel**, **cyon `my.cyon.ch`**, **Metanet**, **Hoststar MyPanel** oder **Swisscom / SWITCH**).
3. Der integrierte **CNAME-Rechner** erzeugt die exakte Zeile für die Kundendomain:
   ```dns
   _acme-challenge.kunde.ch.  600  IN  CNAME  _acme-challenge.kunde.ch.acme-auth.mawi.ch.
   ```
4. Mit dem Button **„DNS / CNAME jetzt live prüfen“** validiert AutoCert sofort im öffentlichen DNS, ob die Weiterleitung aktiv ist.

---

## 2. Unterstützte Öffentliche ACME-CAs (inkl. EAB)

| CA / Vorlage im WebGUI | Directory URL | EAB |
| :--- | :--- | :--- |
| **Let's Encrypt – Staging** | `https://acme-staging-v02.api.letsencrypt.org/directory` | Nein (ideal für Tests ohne Rate-Limits) |
| **Let's Encrypt – Production** | `https://acme-v02.api.letsencrypt.org/directory` | Nein (kostenlos, 90 Tage) |
| **ZeroSSL** | `https://acme.zerossl.com/v2/DV90` | Ja (`KID` + `HMAC`) |
| **Google Trust Services** | `https://dv.acme-v02.api.pki.goog/directory` | Ja (`KID` + `HMAC`) |
| **SwissSign / Sectigo / DigiCert** | Frei konfigurierbare Enterprise-Directory-URL | Ja (`HS256` EAB) |
