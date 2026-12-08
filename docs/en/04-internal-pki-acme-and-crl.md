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
- **Access without EAB (optional, per source):** Under *Client access*, "Require EAB" can be switched off per sub-CA and per public proxy (DNS provider). Accounts without EAB are then allowed – but only from the given source networks (CIDR) and only for the given domains; both are required. Internally such accounts must prove every name via `http-01` (port 80 on the target); wildcards and systems without port 80 still need an EAB token with `allow_preauthorized`. For the public proxy the public CA validates via DNS-01. The default stays "Require EAB".
- **Account security:** Every ACME request is JWS-signed with the account key (ES256/ES384/RS256), every nonce is single-use, and an account is only valid for the sub-CA or proxy it was created under. Revoking or expiring an EAB token and switching off access without EAB take effect immediately for existing accounts. Accounts are kept in memory only; clients re-register after a restart.
- **Local delivery on port `8080` (plain HTTP according to RFC 5280):**
  - `/crl/<subca-slug>.crl` (binary DER for Windows/AD/FortiGate/NetScaler)
  - `/crl/<subca-slug>.crl.pem`, `.crl.json`, `.crl.csv` and `/ocsp/<subca-slug>`
  - CRLs and OCSP responses are cached briefly; a revocation immediately forces a new CRL. The CRL number increases monotonically (RFC 5280 §5.2.3).
- **Guided CRL publishers in the web UI:**
  - `smb_share` (Windows SMB/UNC or local web directory)
  - `ad_ldap_cdp` (direct LDAPS update of the Active Directory `cRLDistributionPoint`)
  - `sftp_scp` (DMZ/public web servers via OpenSSH)
  - `s3_blob` (S3 / MinIO / Azure Blob Storage)
  - `webhook_rest` (HMAC-SHA256-signed JSON webhook)
