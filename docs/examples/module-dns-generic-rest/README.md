# Generic REST DNS (example module)

Sets the ACME `_acme-challenge` TXT record through a minimal REST API:

- `POST /records` with `{"fqdn": "...", "value": "..."}` and header `X-Api-Key` → `{"id": "..."}`
- `DELETE /records/{id}`

Package: `zip autocert-module.zip module.json module.json.sig README.md` (signature optional).
See chapter "Extension modules" in the AutoCert documentation.
