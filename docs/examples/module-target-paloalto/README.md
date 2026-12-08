# Palo Alto Networks PAN-OS (target module)

Deploys a certificate to a PAN-OS firewall or Panorama through the XML API:

1. `type=import&category=certificate` – certificate with chain (PEM) under the configured name
2. `type=import&category=private-key` – the matching private key (unencrypted PEM; PAN-OS requires a
   `passphrase` parameter, which is ignored for unencrypted keys)
3. `type=commit` – partial commit of the API administrator's changes only

PAN-OS answers HTTP 200 even on errors; each step therefore checks for `status="success"` in the reply.

## Setup on the firewall

- Create a dedicated administrator with an admin role that allows XML API import and commit.
- Generate its API key: `https://<fw>/api/?type=keygen&user=<admin>&password=<password>`
  (copy the value of `<key>`).
- Deploy once, then select the certificate name in the SSL/TLS service profile (GlobalProtect,
  management UI, …). Later deployments replace the certificate under the same name.

**Status:** built against the PAN-OS XML API documentation, not yet tested on a real device.
Test it on a lab firewall or in a maintenance window first.

Package: `zip autocert-module.zip module.json README.md`, upload under Administration → Modules.
