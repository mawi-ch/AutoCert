# Generic REST appliance (example module)

Deploys a certificate to a device with a small REST API:

1. `POST /api/login` with `{"username", "password"}` → `{"token": "..."}`
2. `PUT /api/certificates/{name}` with `Authorization: Bearer <token>` and `{"certificate", "chain", "private_key"}`

The module declares `needs_private_key: true`, so the private key leaves AutoCert – this is shown before activation.
See chapter "Extension modules" in the AutoCert documentation.
