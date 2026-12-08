# Public Certificates, DNS-01 Providers & CNAME Delegation

## 1. How ACME DNS-01 Works (without inbound firewall ports)

With **ACME DNS-01**, AutoCert obtains single-FQDN and wildcard certificates (`*.example.com`) completely **without inbound firewall ports** (no port 80/443 from the Internet needed):
1. AutoCert requests a certificate from the public CA (e.g. Let's Encrypt, ZeroSSL, Google Trust Services).
2. The CA demands a temporary DNS TXT record under `_acme-challenge.<domain>`.
3. AutoCert sets this TXT record fully automatically through the DNS provider's API and removes it again after validation.

In the web UI under **Public SSL & DNS-01** there are both direct API drivers (DACH, Europe & global) and guided CNAME delegation templates.

### A. Direct Native DNS REST APIs
- **Cloudflare (`cloudflare`):** Global DNS provider with a scoped zone API token (`Zone:DNS:Edit`).
- **Microsoft Azure DNS (`azure_dns`):** Service principal / managed identity with the *DNS Zone Contributor* permission.
- **Hetzner DNS (`hetzner`) / IONOS (`ionos`) / netcup (`netcup`):** Common providers in German-speaking countries.
- **Infomaniak DNS (`infomaniak`) / Exoscale (`exoscale`):** European/Swiss cloud DNS APIs (`EXO2-HMAC-SHA256`, `api.infomaniak.com`).
- **PowerDNS / Infoblox / RFC 2136 TSIG (BIND9 / Windows DNS) / signed webhook:** For own name servers and enterprise DNS.

---

## 2. What is CNAME Delegation and Why Is It So Safe?

Many web hosters offer **no API** in the standard customer panel for automatic TXT records — or an API key would give full access to all DNS records (including `MX`, `A`, `SPF`) of your main domain.

The solution is a **one-time CNAME record** on your main domain (`example.org`):
1. At an API-capable provider (e.g. **Cloudflare**, **Hetzner**, **Infomaniak** or **Exoscale**) you create a small, isolated **challenge zone** (e.g. `acme-auth.example.com`).
2. In AutoCert you store the API credentials **only for this challenge zone** (`acme-auth.example.com`). Your production main domain stays completely untouched!
3. In your hoster's panel you set the following CNAME record once:
   ```dns
   _acme-challenge.app.example.org.  600  IN  CNAME  _acme-challenge.app.example.org.acme-auth.example.com.
   ```
   *(For wildcard certificates `*.example.org` the record is `_acme-challenge.example.org.` → `_acme-challenge.example.org.acme-auth.example.com.`)*
4. When Let's Encrypt later queries `_acme-challenge.app.example.org`, the DNS resolver automatically follows the CNAME to `acme-auth.example.com` and reads the TXT value AutoCert has set there.
5. With **"Check DNS / CNAME live"** AutoCert immediately validates in public DNS whether the delegation is active.

---

## 3. Supported Public ACME CAs (including EAB)

| CA / template in the web UI | Directory URL | EAB |
| :--- | :--- | :--- |
| **Let's Encrypt – Staging** | `https://acme-staging-v02.api.letsencrypt.org/directory` | No (ideal for tests without rate limits) |
| **Let's Encrypt – Production** | `https://acme-v02.api.letsencrypt.org/directory` | No (free, 90 days) |
| **ZeroSSL** | `https://acme.zerossl.com/v2/DV90` | Yes (`KID` + `HMAC`) |
| **Google Trust Services** | `https://dv.acme-v02.api.pki.goog/directory` | Yes (`KID` + `HMAC`) |
| **DigiCert / Sectigo / SwissSign** | Freely configurable enterprise directory URL | Yes (`HS256` EAB) |

---

## 4. Checking DNS: CAA, DNSSEC and name servers

- **When ordering**, "Check DNS" below the names shows a traffic light (`POST /api/v1/dns-check`):
  - **CAA (RFC 8659):** AutoCert finds the relevant CAA RRset (the name first, then its parents) and checks whether the CA of the selected ACME account may issue – `issue`, `issuewild` for wildcards, plus the `validationmethods` parameter. Without CAA, AutoCert suggests a record, e.g. `example.com. CAA 0 issue "letsencrypt.org; validationmethods=dns-01"`. The CA identifier comes from the ACME directory (`caaIdentities`) or a list of known CAs.
  - **DNSSEC:** whether the resolver validated the answer (AD bit). This is only meaningful with a validating resolver, so it is a warning at most.
  - **Name servers:** AutoCert asks every authoritative name server for the SOA serial. If they differ, a change (including the `_acme-challenge` TXT) has not reached all of them yet.
- **Before every public order** AutoCert checks CAA and stops with a clear message if the record forbids the CA – instead of an error from the CA.
- **Daily** the scheduler checks the names of all public certificates. If CAA forbids the CA, an alert is raised that resolves itself once fixed.
- Lookups use the DNS server from *System* ("DNS server for ACME checks"), otherwise the system's.
- **Tips:** bind CAA to your ACME account with `accounturi=<account URL>`; `issuewild ";"` forbids wildcards; only enable DNSSEC when your DNS provider supports it properly – broken DNSSEC (SERVFAIL) blocks every issuance.
