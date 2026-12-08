# Internal PKI, Certificate Vault (`.pfx`), ACME EAB & Revocation Lists

## 1. Two-Tier CA Hierarchy & Attachment to Offline Root CAs (XCA / OpenSSL / AD CS)

AutoCert supports two operating models for your internal PKI:

1. **Own two-tier PKI inside AutoCert:**
   - **Root CA (`ECDSA-P384` / `RSA-4096`):** Sealed with your admin passphrase (`Argon2id`) and kept locked (`locked_offline`) in normal operation. After creation a backup card (ID, CN, passphrase, root certificate) can be shown, copied and printed once.
   - **Issuing sub-CA:** Signed once with the root CA and handles the daily ACME, certificate, CRL and OCSP operation.
2. **Operation as an issuing sub-CA under an existing offline root CA (e.g. XCA, OpenSSL, Easy-RSA, EJBCA or Microsoft AD CS):**
   - Under **Internal CA & Certificates** leave the field *Parent root CA* empty and generate an **external sub-CA CSR** (`pending_csr`).
   - Sign this CSR in your existing offline root CA:
     - **In XCA (X Certificate and Key Management):** import the CSR → tab *Sign* → choose the **`[default] CA`** template (important: `Basic Constraints: CA=TRUE`, `Key Usage: Certificate Sign, CRL Sign`, mind the `Path Length`).
     - **In Microsoft AD CS:** `certreq -submit -attrib "CertificateTemplate:SubCA" subca.csr subca.cer`
     - **With OpenSSL / Easy-RSA:** sign with the `v3_intermediate_ca` extension.
   - Then upload the signed sub-CA certificate including the root CA chain in the web UI under **Certificate Vault (.pfx) & Revocation Lists → Activate sub-CA CSR**.

---

## 2. Certificate Vault: Audited `.pfx` Export & Third-Party Import

In the menu **Certificate Vault (.pfx) & Revocation Lists** the following functions are available for all certificates:
- **Public PEM download:** single certificate (`.crt`) and full chain (`fullchain.pem`).
- **Password-protected PKCS#12 (`.pfx`) & PEM key export:** Requires a protection password (at least 6 characters) and the dedicated permission `certs:export_key` (roles `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; a `DeployOperator` may deploy but not download keys). The GUI asks for confirmation. Every key export – and every denied attempt – is recorded immutably in the SHA-256 audit hash chain (`cert.private_key_exported` / `cert.private_key_export_denied`).
- **Import of existing certificates:** Existing `.pfx`/`.p12` files or PEM pairs can be uploaded into the vault (including a cryptographic check that private and public key match).
- **API responses never contain sealed secrets:** private keys, credentials and tenant keys are not returned by any list or detail endpoint.

---

## 3. Internal ACME Server (`:8444`) & Revocation Lists (`:8080` + 5 CRL Publishers)

- **Internal ACME with EAB policies:** Lets Synology DSM, Windows (`win-acme`) and Linux (`certbot`) obtain internal certificates automatically – thanks to `allow_preauthorized` even without an open port 80 on the target. EAB tokens can be viewed and revoked at any time in the *EAB tokens* tab.
- **Access without EAB (optional, per source):** Under *Client access*, "Require EAB" can be switched off per sub-CA and per public proxy (DNS provider). Accounts without EAB are then allowed – but only from the given source networks (CIDR) and only for the given domains; both are required. Internally such accounts must prove every name via `http-01` (port 80 on the target) or `dns-01`, wildcards via `dns-01`; systems that cannot complete any challenge need an EAB token with `allow_preauthorized`. For the public proxy the public CA validates via DNS-01. The default stays "Require EAB".
- **Account security:** Every ACME request is JWS-signed with the account key (ES256/ES384/RS256), every nonce is single-use, and an account is only valid for the sub-CA or proxy it was created under. Revoking or expiring an EAB token and switching off access without EAB take effect immediately for existing accounts. Accounts are stored and survive a restart; open orders do not (clients simply create a new one).
- **Challenges:** `http-01` (redirects only to http/https on port 80/443, at most 10) and `dns-01` (TXT `_acme-challenge.<name>`, looked up via the DNS server from *System*, otherwise the system's). `tls-alpn-01` (RFC 8737) is not available yet.
- **dns-01 for internal zones – where does the DNS data come from?** **The client itself** (certbot, lego, win-acme, acme.sh …) sets the TXT `_acme-challenge.<name>` with its own DNS plugin, e.g. via RFC 2136 (TSIG) on AD DNS or BIND. AutoCert stores no DNS credentials for this and **only reads the TXT**. It reads via *System › Access points*: **"DNS server per zone"** takes one server per zone (e.g. `corp.local` → `10.0.0.53`, also valid for all subzones; the longest matching zone wins). All other names use "DNS server for dns-01 checks", and if that is empty, the system resolver. CAA, propagation and DNS checks of public orders use the same mapping (split DNS).
- **Domain patterns** for EAB tokens and access without EAB: exact name (`nas.example.com`), `*.example.com` (all subdomains, not `example.com` itself), a wildcard in the first label only (`nas*.example.com` matches `nas1.example.com`, never `nas.evil.com`) or `*` (everything). AutoCert rejects other patterns when they are saved.
- **Renew with the same values:** "Renew" in the detail view reissues an internal certificate with the same CA, profile, names, algorithm and lifetime, moves the targets over and redeploys (`POST /api/v1/certificates/{id}/renew`). The old certificate can be revoked after n days (reason `superseded`; 0 = immediately, empty = never). Automatic renewal starts `RenewBeforeDays` before expiry (default 14), at most a third of the lifetime; failures and expiring certificates raise alerts.
- **Input is validated:** slug, CN/O/OU (at most 64 characters), country (two letters), algorithm, lifetime (root 1–30 years, sub-CA 1–20 years, leaf 1–825 days) and SANs; invalid values return 400 instead of being dropped silently. The **Code Signing** profile sets EKU CodeSigning, KeyUsage DigitalSignature and no SANs.
- **Local delivery on port `8080` (plain HTTP according to RFC 5280):**
  - `/crl/<subca-slug>.crl` (binary DER for Windows/AD/FortiGate/NetScaler)
  - `/crl/<subca-slug>.crl.pem`, `.crl.json`, `.crl.csv` and `/ocsp/<subca-slug>`
  - `/ca/<slug>.crt` (DER) and `/ca/<slug>.pem`: the CA certificate for the AIA entry (caIssuers)
- **CRL, OCSP and AIA URLs per CA:** the default is the public base URL (*System*, the first step of the internal PKI in the quick start). In the CA table each CA can have its own URLs; they **replace** the default for that list (list both to keep both). A sub-CA's URLs go into the certificates it issues, the root CA's URLs into new sub-CA certificates. For sub-CA certificates AutoCert only sets OCSP if the root has its own OCSP URLs (the built-in responder does not sign for the passphrase-protected root). Changes only apply to newly issued certificates.
  - CRLs and OCSP responses are cached briefly; a revocation immediately forces a new CRL. The CRL number increases monotonically (RFC 5280 §5.2.3).
- **Guided CRL publishers in the web UI:**
  - `smb_share` (Windows SMB/UNC or local web directory)
  - `ad_ldap_cdp` (direct LDAPS update of the Active Directory `cRLDistributionPoint`)
  - `sftp_scp` (DMZ/public web servers via OpenSSH)
  - `s3_blob` (S3 / MinIO / Azure Blob Storage)
  - `webhook_rest` (HMAC-SHA256-signed JSON webhook)

---

## 4. Key Algorithms: What Do Clients Understand?

Each select field shows a hint. In short:

| Algorithm | Use | Careful with |
| :--- | :--- | :--- |
| **ECDSA P-256** | Modern default, fast; Windows 7 / Server 2008 R2 and later, macOS/iOS, Android, current browsers | older appliances, printers, IP phones, IoT, old Java versions, VMware ESXi/vCenter, older RADIUS/802.1X clients |
| **ECDSA P-384** | like P-256, mainly for CAs | like P-256 |
| **RSA 2048** | widest compatibility | – |
| **RSA 4096** | long-lived root CAs | embedded devices that only support up to 2048 bits |

- Domain controllers, NPS/RADIUS and Exchange: choose RSA (2048 or larger).
- Clients must understand the algorithm of **every** certificate in the chain. For the widest compatibility build the whole chain (root, sub-CA, leaf) with RSA.
