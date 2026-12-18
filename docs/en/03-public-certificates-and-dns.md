# 03 – Public Certificates, DNS-01 Providers & CNAME Delegation

## 1. How ACME DNS-01 Works (without inbound firewall ports)

With **ACME DNS-01**, AutoCert obtains single-FQDN and wildcard certificates (`*.example.com`) completely **without inbound firewall ports** (no port 80/443 from the Internet needed):
1. AutoCert requests a certificate from the public CA (e.g. Let's Encrypt, ZeroSSL, Google Trust Services).
2. The CA demands a temporary DNS TXT record under `_acme-challenge.<domain>`.
3. AutoCert sets this TXT record fully automatically through the DNS provider's API and removes it again after validation.

In the web UI under **Public SSL & DNS-01** there are both direct API drivers (DACH, Europe & global) and guided CNAME delegation templates.

### A. Direct DNS APIs
- **As an extension module (chapter 8):** Cloudflare, Azure DNS (app registration with the *DNS Zone Contributor* role), Amazon Route 53, Infomaniak, Exoscale, Hetzner, IONOS, netcup, hosttech, deSEC, DigitalOcean, GoDaddy, Gandi, Porkbun, PowerDNS and Infoblox NIOS. The superadmin activates them under *Administration › Extension modules*; then they appear in the provider list.
- **Built in:** RFC 2136 with TSIG (BIND9, Knot, PowerDNS; accepts Base64 directly from `tsig-keygen` or hex, with TCP fallback and response TSIG MAC verification), signed webhook (requires both present and cleanup URLs), and **Windows DNS through the AutoCert agent** (`agent_windows_dns`). Note: Windows DNS Server only supports GSS-TSIG, not HMAC-SHA256 TSIG – use the AutoCert agent there.

**Windows DNS through the agent:** A Windows agent in the internal network sets the TXT record with the `DnsServer` PowerShell module (`Add-/Remove-DnsServerResourceRecord`) – no open port 53 and no TSIG. The agent runs on a DNS server or a server with the RSAT DNS tools; minimal delegated write permissions on `_acme-challenge` are recommended over broad `DnsAdmins` membership. Fields: agent ID (from *Systems › Agents*), zone and optionally the DNS server (empty = local). AutoCert waits at most 2 minutes for the agent to acknowledge.

---

## 2. What is CNAME Delegation and Why Is It So Safe?

Many web hosters offer **no API** in the standard customer panel for automatic TXT records — or an API key would give full access to all DNS records (including `MX`, `A`, `SPF`) of your main domain.

```diagram dns01-cname
 example.org (hoster, no API)            acme-auth.example.com (challenge zone with API)
 _acme-challenge.app  --- CNAME --->      _acme-challenge.app.example.org   TXT "…"
        ^                                         ^
        | 3. CA queries and follows the CNAME      | 1. AutoCert sets the TXT via the API
 [Public CA]  <--- 2. order ---  [AutoCert]
```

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
  - **DNSSEC:** whether the resolver validated the answer (AD bit); a `SERVFAIL` caused by broken DNSSEC is flagged as an immediate failure because public CAs will refuse issuance.
  - **Name servers:** AutoCert asks every authoritative name server for the SOA serial. If they differ, a change (including the `_acme-challenge` TXT) has not reached all of them yet.
- **Before every public order** AutoCert checks CAA and stops with a clear message if the record forbids the CA – instead of an error from the CA.
- **Daily** the scheduler checks the names of all public certificates. If CAA forbids the CA, an alert is raised that resolves itself once fixed.
- Lookups use the DNS server from *System*: with split DNS the "DNS server per zone", otherwise "DNS server for dns-01 checks", otherwise the system's.
- **Tips:** bind CAA to your ACME account with `accounturi=<account URL>`; `issuewild ";"` forbids wildcards; only enable DNSSEC when your DNS provider supports it properly – broken DNSSEC (SERVFAIL) blocks every issuance.

---

## 5. Tracking an order, DNS-01 test run, common errors

- **Guided order:** *Certificates › New certificate › Order publicly* leads through names, checks, order and rollout (see chapter 4, section 2); the form under *Certificate authorities › Public* additionally offers ACME profiles.
- **Order as a background job:** an order keeps running independently of the browser (`POST /api/v1/certificates/public` answers immediately with `202 {"job_id": …}`). The web UI shows every step live: directory, CAA, ACME account, order, TXT set, waiting for the name servers, challenge, validation, issuance, cleanup. If validation fails, the **CA's reason** is in the log (e.g. "No TXT record found at _acme-challenge.www.example.ch"). The same steps are in the server log (`[ACME] …`). Status: `GET /api/v1/acme-jobs/{id}`.
- **History:** below the order form are the tenant's last 20 orders and DNS tests with their steps (until the server restarts; the audit entries are permanent).
- **Propagation:** before triggering the challenge, AutoCert asks **every authoritative name server** of the zone directly for the TXT and waits until all return it (at most the provider's propagation time, default 90 s). If it is still missing, AutoCert stops and names the missing name servers instead of letting the CA fail.
- **Edit and test a DNS provider:** the pencil next to a provider changes name, challenge zone (alias) and propagation time. **"Test DNS-01"** sets a random TXT for a name, waits for all name servers and deletes it again – without a CA. Wrong API permissions, a wrong zone or a missing CNAME show up before ordering.
- **Common errors:**
  - *Challenge zone without a dot* (e.g. `admin`): usually filled in by the browser. The TXT then lands at `_acme-challenge.<name>.admin`, where the CA never looks. AutoCert now rejects such values; fix existing providers with the pencil (clear the field).
  - *Challenge zone without CNAME:* if a zone is set, AutoCert checks before ordering that `_acme-challenge.<name>` points there via CNAME, and otherwise stops with the expected record.
  - *Wildcard and a name on the same level* (`*.example.ch` + `www.example.ch`): Let's Encrypt rejects the order because the wildcard already covers the name. AutoCert reports this immediately (400); drop the single name. The domain itself (`example.ch`) is not covered by the wildcard.

---

## 6. Public ACME 2026+ (47-Day/6-Day Readiness, ARI, Profiles & Revocation)

- **Multiple ACME accounts & proxy EAB tokens:** Within a tenant you can maintain as many public ACME accounts as needed (e.g. Let's Encrypt Staging, Production, ZeroSSL, GTS). On the **Public ACME Proxy**, a single DNS provider supports unlimited EAB tokens, and each token can optionally override the provider's default ACME account (`acme_account_id`) so staging hosts use Let's Encrypt Staging while production hosts use Production through the same DNS provider.
- **ACME Profiles (`meta.profiles`):** Supported CAs (e.g. Let's Encrypt `shortlived` / `tlsserver`) advertise profiles in their directory and can be chosen when ordering.
- **ACME Renewal Information (ARI, RFC 9773):** The scheduler polls the CA's `renewalInfo` endpoint, spreads renewals cleanly inside the CA's `suggestedWindow`, sends `replaces` on renewal orders, and shows active ARI guidance in the certificate modal.
- **Proportional thresholds & exponential backoff:** Short-lived certificates (such as 47d or 6d) scale expiry warnings proportionally (`min(21d, lifetime/3)` and `min(7d, lifetime/6)`). Failed renewals back off exponentially (`15m → 1h → 4h → 12h`, respecting `Retry-After`).
- **Per-DNS-provider `allowed_domains`:** Optionally restricts which domains a DNS provider may request/update.
- **Real revocation (RFC 8555 §7.6):** Revoking a `public_acme` certificate first sends a signed `revokeCert` call to the public CA (fail-closed) before updating local state.

## 7. dns-persist-01: set once instead of per order

With dns-persist-01 (draft `draft-ietf-acme-dns-persist`), a **persistent** TXT record at `_validation-persist.<domain>` proves control of the domain. AutoCert then no longer needs write access to DNS. As of December 2026, Google Trust Services offers it in production, Let's Encrypt only in staging.

- If the CA offers dns-persist-01 for an order and the record is missing, the order runs via dns-01 as usual. The order log then shows the record you set **once** – for wildcards with `policy=wildcard`, which then also covers all subdomains.
- If the record is present, AutoCert uses it and sets no TXT record any more.
- AutoCert recognises the version from the challenge object: from draft -02 (`issuerDomainNames`) `accounturi` holds a hash of domain, account key and account URL, with -01 (`issuer-domain-names`) the account URL itself. Changing the ACME account or its key therefore needs a new record.
