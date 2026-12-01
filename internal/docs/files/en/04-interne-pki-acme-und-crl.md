# Internal PKI, Cert Vault (`.pfx`), ACME-EAB & CRL/OCSP

## 1. Two-Tier CA Hierarchy & Offline Root CAs (XCA / OpenSSL / AD CS)

1. **Built-in 2-Tier PKI:**
   - **Root CA (`ECDSA-P384` / `RSA-4096`):** Protected with your Argon2id passphrase and kept `locked_offline` during normal operation.
   - **Issuing Sub-CA:** Signed once by the Root CA to handle daily ACME, certificate issuance, CRL, and OCSP operations.
2. **External Offline Root CA (XCA, OpenSSL, Easy-RSA, EJBCA, or Microsoft AD CS):**
   - Generate an external Sub-CA CSR (`pending_csr`) under **Internal CA & Certs**.
   - Sign the CSR in **XCA** (`[default] CA` template with `CA=TRUE`, `Certificate Sign, CRL Sign`), **OpenSSL** (`v3_intermediate_ca`), or **Microsoft AD CS** (`SubCA` template).
   - Upload and activate the signed Sub-CA certificate + chain under **Cert Vault (.pfx) & CRL → Activate Sub-CA CSR**.

---

## 2. Certificate Vault: Audited `.pfx` Export & Import

- **Public PEM Download:** Leaf `.crt` and `fullchain.pem`.
- **Password-Protected PKCS#12 (`.pfx`) & PEM Key Export:** Requires a >=6-character password and `PKIOperator` / `TenantAdmin` role. Every private key export is recorded in the SHA-256 audit hash chain (`cert.private_key_exported`).
- **Import Existing Certificates:** Upload `.pfx`/`.p12` archives or PEM bundles with automatic cryptographic key-pair verification.

---

## 3. Internal ACME (`:8444`) & CRL/OCSP (`:8080` + 5 CRL Publishers)

- **Internal ACME with EAB Policies:** Enables Synology DSM, `win-acme`, and `certbot` to obtain internal certificates without opening port 80 (`allow_preauthorized`).
- **Read-Only HTTP on Port `8080`:** `/crl/<slug>.crl` (DER), `.crl.pem`, `.crl.json`, `.crl.csv`, and `/ocsp/<slug>`.
- **5 CRL Publishers:** `smb_share`, `ad_ldap_cdp` (Port 636), `sftp_scp`, `s3_blob`, and `webhook_rest`.
