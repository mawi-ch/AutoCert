# Public Certificates, DNS-01 Providers & CNAME Delegation

## 1. How ACME DNS-01 Works (Zero Inbound Ports)

With **ACME DNS-01**, AutoCert obtains single-FQDN and wildcard certificates (`*.example.com`) **without any inbound firewall ports**:
1. AutoCert requests a certificate from a public CA (Let's Encrypt, ZeroSSL, Google Trust Services, or EAB CAs).
2. The CA requires a temporary `_acme-challenge.<domain>` DNS TXT record.
3. AutoCert creates and cleans up this TXT record automatically via the DNS provider API.

---

## 2. Understanding CNAME Delegation

Many web hosters do not provide a scoped DNS-TXT API, or their API key grants full access to all records (`MX`, `A`, `SPF`).

**CNAME Delegation** keeps your main domain (`example.org`) completely isolated:
1. Maintain a small, dedicated **Challenge Zone** (e.g. `acme-auth.example.com`) at an API-capable provider (Cloudflare, Hetzner, Infomaniak, Exoscale).
2. Store only the Challenge Zone's API token in AutoCert.
3. Add a one-time CNAME record on your main domain:
   ```dns
   _acme-challenge.app.example.org.  600  IN  CNAME  _acme-challenge.app.example.org.acme-auth.example.com.
   ```
4. Use **Test DNS / CNAME Live** in the WebGUI to verify propagation immediately.

---

## 3. Supported Public ACME CAs

| CA / Template | Directory URL | EAB |
| :--- | :--- | :--- |
| **Let's Encrypt – Staging** | `https://acme-staging-v02.api.letsencrypt.org/directory` | No (ideal for testing) |
| **Let's Encrypt – Production** | `https://acme-v02.api.letsencrypt.org/directory` | No (free, 90 days) |
| **ZeroSSL** | `https://acme.zerossl.com/v2/DV90` | Yes (`KID` + `HMAC`) |
| **Google Trust Services** | `https://dv.acme-v02.api.pki.goog/directory` | Yes (`KID` + `HMAC`) |
| **DigiCert / Sectigo / SwissSign** | Custom Enterprise Directory URL | Yes (`HS256` EAB) |
