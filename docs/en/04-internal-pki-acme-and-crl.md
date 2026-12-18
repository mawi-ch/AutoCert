# 04 – Internal PKI, Certificate Vault (`.pfx`), ACME EAB & Revocation Lists

## 1. Two-Tier CA Hierarchy & Attachment to Offline Root CAs (XCA / OpenSSL / AD CS)

```diagram pki-hierarchy
[Root CA]  passphrase, locked in normal operation
   ├── [Sub-CA servers]  ──> server, client, DC certificates (ACME, EST, UI)
   └── [Sub-CA devices]  ──> …
Revocation info: http://<autocert>:8080/crl/<sub-ca>.crl · /ocsp/<sub-ca> · /ca/<slug>.pem
```

AutoCert supports two operating models for your internal PKI:

1. **Own two-tier PKI inside AutoCert:**
   - **Root CA (`ECDSA-P384` / `ECDSA-P256` / `RSA-4096` / `Ed25519`):** Sealed with your admin passphrase (`Argon2id`) and kept locked (`locked_offline`) in normal operation. After creation a backup card (ID, CN, passphrase, root certificate) can be shown, copied and printed once. *Refresh Root CRL* manually re-signs its 1-year CRL; monitoring alerts when less than 30 days remain.
   - **Issuing sub-CA:** Signed once with the root CA (optionally with EKU purpose constraints, max leaf lifetime, and extended Name Constraints including excluded DNS, IP CIDRs and email) and handles daily ACME, certificate, external PKCS#10 CSR signing, CRL and OCSP operation. Own issuing sub-CAs can be revoked via the root CA (`revoke`).
2. **Operation as an issuing sub-CA under an existing offline root CA (e.g. XCA, OpenSSL, Easy-RSA, EJBCA or Microsoft AD CS):**
   - Under **Internal CA & Certificates** leave the field *Parent root CA* empty and generate an **external sub-CA CSR** (`pending_csr`).
   - Sign this CSR in your existing offline root CA:
     - **In XCA (X Certificate and Key Management):** import the CSR → tab *Sign* → choose the **`[default] CA`** template (important: `Basic Constraints: CA=TRUE`, `Key Usage: Certificate Sign, CRL Sign`, mind the `Path Length`).
     - **In Microsoft AD CS:** `certreq -submit -attrib "CertificateTemplate:SubCA" subca.csr subca.cer`
     - **With OpenSSL / Easy-RSA:** sign with the `v3_intermediate_ca` extension.
   - Then upload the signed sub-CA certificate including the root CA chain in the web UI under **Certificate Vault (.pfx) & Revocation Lists → Activate sub-CA CSR**.

---

## 2. Certificate Vault: Audited `.pfx` Export & Third-Party Import

**New certificate step by step:** *Certificates › New certificate* (or *New* at the top right) leads to a certificate in four steps: source (internal, public or import), names, issue or order, roll out to connected systems. While typing, the flow checks the names against the name constraints of the sub-CA (RFC 5280, 4.2.1.10) or the allowed domains of the DNS provider and – for public certificates – on request CAA, DNSSEC and name servers. CSR signing, IP addresses, subject fields and ACME profiles stay in the full form under *Certificate authorities › Internal* or *› Public*.

Under **Certificates** the following functions are available for all certificates:
- **Public PEM download:** single certificate (`.crt`) and full chain (`fullchain.pem`).
- **Password-protected PKCS#12 (`.pfx`) & PEM key export:** Requires a protection password (at least 12 characters, 100,000 PBKDF2 iterations) and the dedicated permission `certs:export_key` (roles `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; a `DeployOperator` may deploy to existing targets but neither download keys nor create targets, since a new target decides where the key is sent). `.cer`, `.chain.pem` and `.p7b` (PKCS#7) exports are also included. Every key export – and every denied attempt – is recorded immutably in the SHA-256 audit hash chain (`cert.private_key_exported` / `cert.private_key_export_denied`).
- **Import of existing certificates:** Existing `.pfx`/`.p12` files or PEM pairs can be uploaded into the vault (including a cryptographic check that private and public key match).
- **API responses never contain sealed secrets:** private keys, credentials and tenant keys are not returned by any list or detail endpoint.

---

## 3. Internal ACME Server (`:8444`) & Revocation Lists (`:8080` + 5 CRL Publishers)

- **Internal ACME with EAB policies:** Lets Synology DSM, Windows (`win-acme`) and Linux (`certbot`) obtain internal certificates automatically – thanks to `allow_preauthorized` even without an open port 80 on the target. EAB tokens can be viewed and revoked at any time in the *EAB tokens* tab.
- **Access without EAB (optional, per source):** Under *Devices & clients*, "Require EAB" can be switched off per sub-CA and per public proxy (DNS provider). Accounts without EAB are then allowed – but only from the given source networks (CIDR) and only for the given domains; both are required. Internally such accounts must prove every name via `http-01` (port 80 on the target) or `dns-01`, wildcards via `dns-01`; systems that cannot complete any challenge need an EAB token with `allow_preauthorized`. For the public proxy the public CA validates via DNS-01. The default stays "Require EAB".
- **Account security & RFC 8555 endpoints:** Every ACME request is JWS-signed with the account key (ES256/ES384/EdDSA/RS256/PS256), every nonce is single-use, and an account is only valid for the sub-CA or proxy it was created under. EAB tokens bind to the first account thumbprint and support `allow_wildcards`, expiry and hourly quotas. The internal ACME server also implements **`revokeCert`** (§7.6, via account `kid` or certificate key `jwk` with immediate CRL refresh) and **`keyChange`** (§7.3.5). Revoking or expiring an EAB token takes effect immediately.
- **Challenges:** `http-01` (redirects only to http/https on port 80/443, at most 10) and `dns-01` (TXT `_acme-challenge.<name>`, looked up via the DNS server from *System*, otherwise the system's). `tls-alpn-01` (RFC 8737: TLS connection on port 443 with SNI and ALPN `acme-tls/1`; the certificate must carry exactly the name and the critical acmeIdentifier extension). Wildcards only via `dns-01`. Recipes for win-acme, certbot, acme.sh, Caddy and FortiGate: section 5.
- **dns-01 for internal zones – where does the DNS data come from?** **The client itself** (certbot, lego, win-acme, acme.sh …) sets the TXT `_acme-challenge.<name>` with its own DNS plugin, e.g. via RFC 2136 (TSIG) on AD DNS or BIND. AutoCert stores no DNS credentials for this and **only reads the TXT**. It reads via *System › Access points*: **"DNS server per zone"** takes one server per zone (e.g. `corp.local` → `10.0.0.53`, also valid for all subzones; the longest matching zone wins). All other names use "DNS server for dns-01 checks", and if that is empty, the system resolver. CAA, propagation and DNS checks of public orders use the same mapping (split DNS).
- **Domain patterns** for EAB tokens and access without EAB: exact name (`nas.example.com`), `*.example.com` (all subdomains, not `example.com` itself), a wildcard in the first label only (`nas*.example.com` matches `nas1.example.com`, never `nas.evil.com`) or `*` (everything). AutoCert rejects other patterns when they are saved.
- **Renew with the same values:** "Renew" in the detail view reissues an internal certificate with the same CA, profile, names, algorithm and lifetime, moves the targets over and redeploys (`POST /api/v1/certificates/{id}/renew`). The old certificate can be revoked after n days (reason `superseded`; 0 = immediately, empty = never). Automatic renewal starts `RenewBeforeDays` before expiry (default 14), at most a third of the lifetime; failures and expiring certificates raise alerts.
- **Input is validated:** slug, CN/O/OU (at most 64 characters), country (two letters), algorithm, lifetime (root 1–30 years, sub-CA 1–20 years, leaf 1–825 days) and SANs; invalid values return 400 instead of being dropped silently. The **Code Signing** profile sets EKU CodeSigning, KeyUsage DigitalSignature and no SANs.
- **Local delivery on port `8080` (plain HTTP according to RFC 5280):**
  - `/crl/<subca-slug>.crl` (binary DER for Windows/AD/FortiGate/NetScaler)
  - `/crl/<subca-slug>.crl.pem`, `.crl.json`, `.crl.csv` and `/ocsp/<subca-slug>`
  - `/ca/<slug>.crt` (DER) and `/ca/<slug>.pem`: the CA certificate for the AIA entry (caIssuers)
- **CRL, OCSP and AIA URLs per CA:** the default is the public base URL (*System*, the first step of the internal PKI in the quick start). In the CA table each CA can have its own URLs; they **replace** the default for that list (list both to keep both). A sub-CA's URLs go into the certificates it issues, the root CA's URLs into new sub-CA certificates. For sub-CA certificates AutoCert only sets OCSP if the root has its own OCSP URLs (the built-in responder does not sign for the passphrase-protected root). Changes only apply to newly issued certificates.
  - CRLs carry the critical `IssuingDistributionPoint` extension (RFC 5280 §5.2.5) and are cached on demand; a revocation immediately forces a new CRL (pruning entries >30 days past expiry). Optionally, a **delegated OCSP responder** certificate (`id-kp-OCSPSigning` + `id-pkix-ocsp-nocheck`, auto-rotated by the scheduler) can be enabled per sub-CA. The CRL number increases monotonically (RFC 5280 §5.2.3).
- **Guided CRL publishers in the web UI:**
  - `smb_share` (Windows SMB/UNC or local web directory)
  - `ad_ldap_cdp` (direct LDAPS update of the Active Directory `cRLDistributionPoint`)
  - `sftp_scp` (DMZ/public web servers via OpenSSH)
  - `s3_blob` (S3 / MinIO / Azure Blob Storage)
  - `webhook_rest` (HMAC-SHA256-signed JSON webhook)

---

### dns-persist-01

The internal ACME server offers dns-persist-01 per `draft-ietf-acme-dns-persist-03` when its address is a domain name (not an IP address): the issuer name is the host of the server URL, `accountHashPrefix` is in the directory (`meta`). Every attempt checks DNS afresh: exact issuer, `accounturi` as a hash over the current and all earlier account keys (after `keyChange`), `policy=wildcard` for wildcards and for `ancestorDomain`, `persistUntil`. An order does not outlive `persistUntil`. Not supported: IP identifiers (`_ip-validation-persist`) and just-in-time validation.

## 4. Key Algorithms: What Do Clients Understand?

Each select field shows a hint. In short:

| Algorithm | Use | Careful with |
| :--- | :--- | :--- |
| **ECDSA P-256** | Modern default, fast; Windows 7 / Server 2008 R2 and later, macOS/iOS, Android, current browsers | older appliances, printers, IP phones, IoT, old Java versions, VMware ESXi/vCenter, older RADIUS/802.1X clients |
| **ECDSA P-384** | like P-256, mainly for CAs | like P-256 |
| **Ed25519** | very fast & modern for Linux/SSH/TLS 1.3 (root, sub-CA & leaf) | older Windows/Java clients and Microsoft services (AD, Exchange, NPS) |
| **RSA 2048** | widest compatibility | – |
| **RSA 4096** | long-lived root CAs | embedded devices that only support up to 2048 bits |

- Domain controllers, NPS/RADIUS and Exchange: choose RSA (2048 or larger).
- Clients must understand the algorithm of **every** certificate in the chain. For the widest compatibility build the whole chain (root, sub-CA, leaf) with RSA.

---

<a id="acme-clients"></a>

## 5. Connecting other ACME clients to AutoCert

AutoCert offers two kinds of ACME directories on port `8444`:

| Purpose | Directory URL | Challenge |
| :--- | :--- | :--- |
| Internal certificates of a sub-CA | `https://<autocert>:8444/acme/<subca-slug>/directory` | `http-01`, `dns-01` or `tls-alpn-01`; none with an EAB token with `allow_preauthorized` |
| Public certificates (public ACME proxy) | `https://<autocert>:8444/acme/public/<dns-provider-id>/directory` | none: AutoCert does DNS-01 with the public CA |

Common to all clients:

- **Trust:** The client must trust the TLS certificate of port `8444`. For the internal CA it also needs the root CA (`http://<autocert>:8080/ca/<slug>.pem`) to verify the issued chain.
- **EAB:** Key ID and HMAC key come from *Devices & clients › EAB tokens*. Without EAB, only "access without EAB" for the source works, restricted to networks and domains.
- **Renewal:** The internal CA lists `renewalInfo` in its directory (ARI, RFC 9773). Clients with ARI support (e.g. Caddy/certmagic and current versions of certbot and win-acme) then renew on their own within the suggested window, and immediately after a revocation. Others renew on their own schedule.

### How an order works

```diagram acme-client
Client                                   AutoCert :8444
 1. Load directory           ─────────>  URLs, nonce, renewalInfo
 2. Create account (+ EAB)   ─────────>  account bound to sub-CA or proxy
 3. Order (names)            ─────────>  check names against token or source
 4. Complete challenge       ─────────>  validate http-01 / dns-01 / tls-alpn-01
    (skipped with allow_preauthorized and for the public proxy)
 5. Finalize (CSR)           ─────────>  sub-CA issues  |  proxy: public CA via DNS-01
 6. Download certificate     <─────────  chain
```

The client generates its key itself; the private key never leaves the system. AutoCert only sees the CSR. An account is valid only for the sub-CA or proxy it was created under; by default an account can get at most 60 certificates per hour (adjustable on the EAB token).

### Limits of the public ACME proxy

- **No revocation via ACME:** AutoCert rejects `revokeCert` on the proxy. You revoke public certificates in the UI (*Certificates*, detail).
- **No ARI from the proxy:** The public CA decides the renewal window; AutoCert itself renews following ARI (chapter 3), the client on its own schedule.
- **The CA's limits apply:** Every order through the proxy counts at the public CA (e.g. Let's Encrypt: certificates per domain and week). Don't let clients reorder too often.
- **Only names of the DNS provider:** Only names in the domains allowed for the DNS provider can be ordered.

### Common errors

| Client message | Cause | Fix |
| :--- | :--- | :--- |
| `certificate verify failed`, `unknown authority` | client does not trust the certificate of `:8444` | import the issuing CA or root into the client's trust store |
| `externalAccountRequired` | source requires EAB, client sends none | create and pass an EAB token, or allow "access without EAB" for networks and domains |
| `rejectedIdentifier` … `not allowed by the policy` | name does not match the token or source | check the domain patterns under *Devices & clients* |
| `unauthorized` … `source IP is not allowed` | source IP is not in the networks of the token or source | check the networks under *Devices & clients* |
| `rateLimited` | hourly quota reached | wait or raise the token quota |
| challenge `invalid` | AutoCert cannot reach port 80/443 or cannot find the TXT | firewall from the AutoCert server to the client, DNS server per zone (section 3) |
| `connection refused` / timeout | port `8444` blocked or IP allowlist | firewall and allowlist of `8444` under *System* |

### win-acme (Windows, IIS)

```powershell
wacs.exe --baseuri https://autocert.example.ch:8444/acme/corp-subca/directory `
  --eab-key-identifier <kid> --eab-key <hmac> `
  --source manual --host www.corp.example.ch --installation iis --installationsiteid <site-id>
```

This also covers IIS servers without the AutoCert agent. With a token with `allow_preauthorized`, win-acme needs no open port 80.

### certbot and acme.sh (Linux)

```bash
certbot certonly --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> --standalone -d www.corp.example.ch

acme.sh --register-account --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  --eab-kid <kid> --eab-hmac-key <hmac> -m pki@example.ch
acme.sh --issue --server https://autocert.example.ch:8444/acme/corp-subca/directory \
  -d www.corp.example.ch --dns dns_nsupdate
```

certbot reads the CA bundle for port `8444` from `REQUESTS_CA_BUNDLE`, acme.sh from `--ca-bundle`.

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

The FortiGate's built-in ACME client solves `tls-alpn-01` on port 443 and falls back to `http-01` on port 80. For **public certificates** the public ACME proxy is simplest: it asks the FortiGate for no challenge. For **internal certificates** point `acme-ca-url` to `https://<autocert>:8444/acme/<subca-slug>/directory`; AutoCert then validates via `tls-alpn-01` on port 443 of the FortiGate, so the name must resolve to its address and port 443 must be reachable from AutoCert.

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

- **FortiOS 7.4** has no EAB: enable "access without EAB" for the proxy, restricted to the FortiGate's address and its name.
- **FortiOS 7.6.3 and later** support EAB: create an EAB token for the proxy. HMAC errors were reported for some 7.6 builds; check the release notes of your build.
- The FortiGate must trust the TLS certificate of port `8444`: import the issuing CA as *Remote CA Certificate*.
- The FortiGate orders one name per certificate.

## 6. EST for devices (RFC 7030)

Switches, access points, printers and other network devices that cannot do ACME often get their certificate through EST (*Enrollment over Secure Transport*). AutoCert offers EST on the TLS listener `:8444`.

1. Under **Devices & clients → EST for devices**, create a profile: label (becomes part of the URL), issuing sub-CA, validity (at most 397 days) and allowed domains (same patterns as for EAB).
2. AutoCert shows URL, user and a generated password **once**. Only a hash of the password is stored.
3. Enter in the device:
   - EST server: `https://<server>:8444/.well-known/est/<label>/`
   - user and password (HTTP Basic)
   - trust anchor: the root CA, or the device fetches the chain via `cacerts`.

| Path | Purpose |
| :--- | :--- |
| `GET …/cacerts` | Chain of the issuing sub-CA (no sign-in, RFC 7030 §4.1) |
| `GET …/csrattrs` | No requirements for the request: answer 204 (§4.5.2) |
| `POST …/simpleenroll` | New certificate from a PKCS#10 request (§4.2.1) |
| `POST …/simplereenroll` | Renewal (§4.2.2): only with the same names as a still valid certificate of this profile |

**Renewal without password:** For `simplereenroll` the device may sign in with its current certificate via TLS client authentication (§3.3.2). AutoCert accepts it only if it comes from the profile's sub-CA, is valid and not revoked, and was issued by exactly this profile; it may only renew its own names. You then need the password only for the first setup and can change it later without breaking renewals. Without a certificate, user and password apply as before.

Rules: the request may contain DNS names only (no IP addresses, e-mail addresses or wildcards), every name must match the allowed domains, and the limits of the sub-CA (name constraints, maximum validity) apply. Per profile you choose the certificate type: TLS server (HTTPS management), client for 802.1X/EAP-TLS (printers, access points and phones use it to sign in at the RADIUS server) or both. The owner is `est:<label>`. Failed sign-ins block the source as with the login. Every issuance is in the audit log (`est.enrolled`).

Not supported: server-side key generation (`serverkeygen`) and full CMC.
