# Extension modules: adding targets and DNS providers

Targets and DNS-01 providers that AutoCert does not ship can be added as a **module** – without a new release and without code. A module is a `module.json` file: form fields plus a fixed sequence of HTTPS calls to exactly one host. It is installed as a ZIP or straight from a GitHub release, and it only becomes active once a superadmin has reviewed and approved it.

## 1. Workflow

1. **Install** under *Administration › Extension modules*: upload a ZIP (`autocert-module.zip`, at most 1 MB) or enter repository and release tag (AutoCert downloads the asset `autocert-module.zip` from github.com).
2. **Review:** the page shows every call (method, path, header names, values used), the target host, whether the private key leaves the system, the SHA-256 of `module.json`, the origin and the signature.
3. **Activate:** signed modules from a trusted publisher are approved with one click; unsigned ones only after typing the module ID to confirm.
4. **Use:** active DNS modules appear with the DNS providers (public orders, DNS test, renewal, public proxy), active target modules under "Modules" in the target form.
5. **Update:** a new version is installed inactive; the previous one keeps running until the new one is approved. Deactivating and removing only work once no target and no DNS provider uses the module.

Every step is in the audit log (`module.installed`, `module.activated`, `module.deactivated`, `module.removed`, `module.key_added`, `module.key_removed`).

## 2. Security model

- **No code:** a module can only describe HTTPS calls. Placeholders look like `{{scope.name|filter}}`; there are no functions, loops or conditions.
- **Strict checks at install time:** unknown JSON fields, undeclared placeholders, unknown filters, paths with a scheme, `//` or `..`, forbidden headers (`Host`, `Content-Length` …) and more than 20 steps are rejected.
- **One host:** all calls go to the host from `base_url` (fixed in the module or a field per target). Redirects are only followed to the same host; HTTPS only.
- **Limits:** 30 s per call, 2 min per action, at most 1 MB response; ZIP at most 1 MB packed, 2 MB unpacked, only `module.json`, `module.json.sig` and `README.md`.
- **Secrets:** secret fields are stored encrypted like the built-in connectors; in error messages they and extracted values (e.g. tokens) are replaced by `***`.
- **Private key:** `{{cert.key}}` is only allowed if the module declares `needs_private_key: true` – the review page shows this prominently.
- **TLS:** certificates are verified. Only if the module declares an `insecure_skip_tls` field (checkbox) and the admin sets it, verification is skipped.
- **Signature:** Ed25519 over `autocert-module:` + SHA-256 of `module.json`. The superadmin manages trusted keys on the same page.
- **Limitation:** target modules run in direct mode (server → target), not through an agent or site relay.

## 3. Format (`module.json`, schema 1)

```json
{
  "schema": 1,
  "kind": "dns",
  "id": "example.dns-api",
  "version": "1.0.0",
  "name": "Example DNS API",
  "publisher": "Example Ltd",
  "description": {"de": "…", "en": "…"},
  "base_url": "https://dns-api.example.com",
  "fields": [
    {"key": "zone", "label": {"de": "Zone", "en": "Zone"}, "required": true},
    {"key": "token", "label": {"de": "API-Token", "en": "API token"}, "secret": true, "required": true}
  ],
  "actions": {
    "present": [{"name": "create TXT", "method": "POST", "path": "/zones/{{cred.zone|url}}/records",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"},
                 "body": "{\"name\": {{rec.name|json}}, \"type\": \"TXT\", \"value\": {{rec.value|json}}}",
                 "expect_status": [201], "extract": {"id": "json:record.id"}}],
    "cleanup": [{"name": "delete TXT", "method": "DELETE", "path": "/records/{{var.id|url}}",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"}}]
  }
}
```

| Element | Meaning |
| :--- | :--- |
| `kind` | `dns` (actions `present`, `cleanup`) or `target` (action `deploy`) |
| `id` | `publisher.module`, lower-case letters, digits, hyphen; the connector/provider code becomes `module:<id>` |
| `base_url` | fixed HTTPS host; otherwise a field `base_url` must exist |
| `fields` | credentials (`secret: true` = password field, encrypted). Types: `text`, `textarea`, `number`, `checkbox` |
| `config_fields` | `target` only: non-secret target settings (e.g. `base_url`, `insecure_skip_tls`) |
| `needs_private_key` | `target` only: allows `{{cert.key}}` |
| `expect_status` | allowed HTTP status codes (default: 2xx) |
| `expect_text` | text the response must contain (for APIs that answer HTTP 200 even on errors) |
| `extract` | values from the response for later steps: `json:a.b.0.c` or `header:Name` |

**Placeholders:**

| Scope | Values |
| :--- | :--- |
| `cred.<field>` | fields from `fields` |
| `cfg.<field>` | fields from `config_fields` |
| `var.<name>` | extracted in an earlier step; `cleanup` sees the values from `present` of the same TXT |
| `rec.fqdn`, `rec.name`, `rec.value`, `rec.values` | DNS only: full name `_acme-challenge.…`, name relative to the `zone` field (`@` for the zone itself), TXT value, all TXT values that should currently exist under this name (on cleanup the remaining ones) |
| `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, `cert.name`, `cert.cn`, `cert.serial`, `cert.sha256`, `cert.sha1` | targets only |

**Filters** (mandatory): `json` (as a JSON string, for bodies), `url` (for paths), `b64` (Base64), `raw` (headers only, no line breaks), `txtlist` (JSON list of quoted TXT contents, for `rec.values`), `pem` (unchanged, only for `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, e.g. in multipart bodies). Paths allow only `url`, bodies `json`, `b64`, `url`, `txtlist`, `pem`, headers `raw`, `b64`, `url`.

Several TXT records of one order (several names, wildcard plus domain) are created and deleted individually. APIs that replace all TXT values of a name at once (RRsets) send `{{rec.values|txtlist}}` in both `present` and `cleanup`; an empty list on the last cleanup removes the RRset.

**Ready-made modules** are in `docs/examples/`: deSEC and DigitalOcean (DNS), Palo Alto PAN-OS (target, not yet tested on a real device) and two generic REST examples.

## 4. Create, check, sign, publish

```bash
autocert-cli module-check module.json                        # same rules as the server
autocert-cli module-keygen publisher.key                     # once; prints the public key
autocert-cli module-sign publisher.key module.json           # writes module.json.sig
zip autocert-module.zip module.json module.json.sig README.md
```

Operators add the public key under *Trusted publisher keys*. For the GitHub import, attach the ZIP to a release as asset `autocert-module.zip`.

Examples: `docs/examples/module-dns-generic-rest/` (DNS) and `docs/examples/module-target-generic-rest/` (target with sign-in, token and upload). Both run in the end-to-end suite (`make e2e`).
