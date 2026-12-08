# DigitalOcean DNS (DNS module)

Sets the ACME `_acme-challenge` TXT record through the DigitalOcean API
(`POST /v2/domains/{zone}/records`) and deletes exactly that record afterwards
(`DELETE /v2/domains/{zone}/records/{id}`). Several values under one name are separate records.

- Field **zone**: the domain as managed at DigitalOcean (e.g. `example.com`).
- Field **token**: a personal access token with the `domain` scopes read, create and delete.

Package: `zip autocert-module.zip module.json README.md`, upload under Administration → Modules.
