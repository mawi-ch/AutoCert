# Extension modules: target systems and DNS providers

AutoCert connects to firewalls, load balancers, hypervisors, storage, cloud services and most DNS providers through **modules**. A module is a `module.json` file: form fields plus a fixed sequence of HTTPS calls, with no code. Integrations can therefore be fixed and added independently of an AutoCert release.

Only methods that need more than HTTPS stay built in: SSH (NGINX, Apache, HAProxy), WinRM, the agent installations for Windows and Linux, the signed webhook, RFC 2136, the CNAME guides and Windows DNS through the agent.

> **Note:** The official modules are covered by mock tests but have not been tested against real devices yet. Try a module on a non-critical device before you roll it out widely. A module keeps a version below 1.0.0 until it has been verified against a real system.

## 1. Official modules and catalog

The official modules live in the repository [mawi-ch/AutoCert-Modules](https://github.com/mawi-ch/AutoCert-Modules). Every release contains one signed ZIP per module (`<id>.zip`) and the catalog `catalog.json`.

- **Bundled:** AutoCert ships a signed copy of the catalog. At startup the server installs missing official modules (inactive). If the bundled catalog has a newer version of an official module, it is installed as "new version waiting"; the current one keeps running until you approve it.
- **Publisher key "AutoCert official":** built in and cannot be deleted. Modules with this signature count as signed; you still have to approve them.
- **Catalog:** *Administration › Extension modules › Catalog* lists all modules by category, with search and the marks "installed", "update" and "needs the private key". "Install" downloads the ZIP, checks it against the catalog checksums and stores it inactive; you then review and activate it in the "Installed" tab.
- **Without internet / mirror:** Under *Catalog address* enter your own `https://…/catalog.json`; the ZIPs are expected in the same directory (`<id>.zip`). If the catalog cannot be reached, AutoCert shows the bundled one and installs from it.

| Category | Modules |
| :--- | :--- |
| Firewalls | Fortinet FortiGate, FortiMail, FortiPAM, Palo Alto PAN-OS, Sophos SFOS, OPNsense, pfSense (REST API package), Cisco FMC |
| Load balancers | Citrix NetScaler (ADC), F5 BIG-IP, Progress Kemp LoadMaster |
| Network | VMware NSX Manager |
| Virtualization | Proxmox VE, VMware vCenter |
| Storage & NAS | Synology DSM, TrueNAS, Proxmox Backup Server |
| Cloud | AWS Certificate Manager, Azure Key Vault, Cloudflare (custom certificate) |
| DevOps & secrets | Kubernetes TLS secret, HashiCorp Vault (KV v2) |
| DNS Switzerland & DACH | Infomaniak, Exoscale, Hetzner, IONOS, netcup, hosttech, deSEC |
| DNS international | Cloudflare, Amazon Route 53, Azure DNS, DigitalOcean, GoDaddy, Gandi, Porkbun, PowerDNS, Infoblox NIOS (WAPI) |

Field descriptions and the required permissions are in each module's README (detail view › README).

## 2. Moving from the built-in integrations (up to 0.9.x)

On the first start of a new version AutoCert switches existing targets and DNS providers to the matching module and activates the modules in use. Every switch is recorded in the audit log (`module.type_migrated`). The fields keep their names, so stored credentials stay valid.

| Before | Now |
| :--- | :--- |
| `fortigate`, `fortimail`, `fortipam`, `netscaler`, `paloalto_panos`, `sophos_sfos`, `kemp_loadmaster`, `f5_bigip`, `synology_dsm`, `proxmox_ve`, `proxmox_pbs`, `vmware_vcenter` | `module:autocert.<name>` (e.g. `module:autocert.paloalto-panos`) |
| DNS `cloudflare`, `infomaniak`, `hetzner`, `ionos`, `netcup` | `module:autocert.<name>` |
| DNS `azure` | `module:autocert.azure-dns` – **new credentials required:** an app registration with `tenant_id`, `client_id`, `client_secret` instead of a static token |
| DNS `powerdns`, `infoblox` | `module:autocert.powerdns`; `server_url` is now `base_url` and must be HTTPS (e.g. behind a reverse proxy). Infoblox NIOS has its own module `autocert.infoblox` (WAPI). |
| DNS `exoscale` | `module:autocert.exoscale` – **fill in the field "Zone (domain)" (`zone_name`) once**; the built-in driver sent the full name and the wrong value field |
| `vmware_esxi` | removed – use vCenter or SSH |

Several bugs of the built-in versions are fixed (among them the F5 upload, the Synology sign-in, cleanup at IONOS and netcup, several TXT values at Azure DNS and PowerDNS, and VIP binding on FortiGate).

## 3. Workflow

1. **Install:** from the catalog or through *Install manually* (upload a ZIP of at most 1 MB, or give a repository and release tag with the asset `autocert-module.zip`).
2. **Review:** Clicking a module in the "Installed" tab shows vendor, publisher, target host, fields, the SHA-256 of `module.json`, origin, signature, every call (method, path, header names, values used) and the README.
3. **Activate:** Approve signed modules of a trusted publisher with one click; unsigned ones only after typing the module ID to confirm.
4. **Use:** Active target modules appear in the target form in their category (e.g. "Appliances & servers › Firewalls"), DNS modules with the DNS providers. They run directly from the server, through a site-relay agent or a local agent.
5. **Update:** A new version is installed inactive; the current one keeps running until you approve again. Deactivating and removing are only possible once no target and no DNS provider uses the module.

Audit log: `module.installed`, `module.activated`, `module.deactivated`, `module.removed`, `module.key_added`, `module.key_removed`, `module.catalog_url_changed`, `module.type_migrated`.

## 4. Security model

- **No code:** A module only describes HTTPS calls. Conditions, loops and sign-in methods are fixed building blocks, not a programming language.
- **Strict checks on install:** unknown fields, undeclared placeholders, unknown filters, paths with a scheme, `//` or `..`, forbidden headers (`Host`, `Content-Length` …) and more than 20 steps are rejected.
- **Fixed hosts:** All calls go to the host of `base_url` (fixed in the module or a field per target). The only second host is the token address of `oauth2_client_credentials`; it is fixed in the module and shown on the review page and in the firewall matrix. Redirects only to the same host, HTTPS only.
- **Limits:** 30 s per call, 2 min per action, at most 1 MB per response; `foreach` at most 20 iterations; ZIP at most 1 MB packed, 2 MB unpacked, only `module.json`, `module.json.sig` and `README.md`.
- **Secrets:** Secret fields are stored encrypted; in error messages they and extracted values (e.g. tokens) are replaced by `***`.
- **Private key:** `{{cert.key}}` and `{{cert.fullchain_key}}` are only allowed if the module declares `needs_private_key: true` – shown clearly on the review page and in the catalog.
- **TLS:** Certificates are verified. Verification is skipped only if the module declares an `insecure_skip_tls` checkbox and you tick it.
- **Signature:** Ed25519 over `autocert-module:` + SHA-256 of `module.json`.

## 5. Format (`module.json`, schema 1)

```json
{
  "schema": 1,
  "kind": "dns",
  "id": "company.dns-api",
  "version": "1.0.0",
  "name": "Company DNS API",
  "publisher": "Company Ltd",
  "vendor": "Company",
  "category": "global",
  "description": {"de": "…", "en": "…"},
  "base_url": "https://dns-api.example.com",
  "fields": [
    {"key": "zone", "label": {"de": "Zone", "en": "Zone"}, "required": true},
    {"key": "token", "label": {"de": "API-Token", "en": "API token"}, "secret": true, "required": true}
  ],
  "actions": {
    "present": [{"name": "create", "method": "POST", "path": "/zones/{{cred.zone|url}}/records",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"},
                 "body": "{\"name\": {{rec.name|json}}, \"type\": \"TXT\", \"value\": {{rec.value|json}}}",
                 "expect_status": [201], "extract": {"id": "json:record.id"}}],
    "cleanup": [{"name": "delete", "method": "DELETE", "path": "/records/{{var.id|url}}",
                 "headers": {"Authorization": "Bearer {{cred.token|raw}}"}}]
  }
}
```

| Element | Meaning |
| :--- | :--- |
| `kind` | `dns` (actions `present`, `cleanup`) or `target` (action `deploy`) |
| `id` | `publisher.module`, lowercase letters, digits, hyphen; the code becomes `module:<id>` |
| `vendor`, `category` | vendor and category for catalog and forms. Targets: `firewall`, `loadbalancer`, `network`, `hypervisor`, `server`, `storage`, `cloud`, `devops`, `webserver`, `other`; DNS: `global`, `ch_dach`, `other` |
| `base_url` | fixed HTTPS host; otherwise a field `base_url` must exist |
| `auth` | sign-in for all steps (see below); a step can replace it with its own `auth` or switch it off with `{"type": "none"}` |
| `fields` | credentials (`secret: true` = password field, encrypted). Types: `text`, `textarea`, `number`, `checkbox`; `default` also applies at runtime when the field is empty |
| `config_fields` | `target` only: non-secret settings (e.g. `base_url`, `insecure_skip_tls`) |
| `needs_private_key` | `target` only: allows `{{cert.key}}` and `{{cert.fullchain_key}}` |

**Steps:**

| Element | Meaning |
| :--- | :--- |
| `method`, `path`, `headers`, `body` | the call; path, header values and body are templates |
| `expect_status` | allowed HTTP status codes (default: 2xx) |
| `expect_text` | text that must appear in the response (for APIs that answer HTTP 200 on errors too) |
| `extract` | values for later steps: `json:a.b.0.c`, `json:` (whole document), selection `json:items[name={{cfg.cert_name|raw}}].id`, `header:Name` |
| `when` | condition, up to three joined by `&&`: `cfg.x`, `cred.x`, `var.x`, `rec.x` (set; `!` = not set), `ok:<step>`, `failed:<step>` |
| `continue_on_error` | an error of this step does not abort; later steps check it with `failed:<step>` (e.g. "update, otherwise create") |
| `foreach` | runs once per line of a field (`cfg.vips`, `cred.x`), at most 20 lines; the line is `{{item|…}}` |

**Sign-in methods (`auth.type`):** `basic` (`username`, `password`), `aws_sigv4` (`access_key`, `secret_key`, optional `session_token`, `region`, `service`), `exoscale_v2` (`access_key`, `secret_key`; Exoscale API v2), `oauth2_client_credentials` (`token_url` with a fixed host, placeholders only in the path; `client_id`, `client_secret`, optional `scope`). Values are templates over `cred` and `cfg`.

**Placeholders** `{{namespace.name|filter}}`:

| Namespace | Values |
| :--- | :--- |
| `cred.<field>`, `cfg.<field>` | fields from `fields` or `config_fields`; list values appear one per line |
| `var.<name>` | extracted in an earlier step; `cleanup` sees the values from `present` of the same TXT |
| `rec.fqdn`, `rec.name`, `rec.value`, `rec.values` | DNS only: full name, name relative to the field `zone` or `zone_name` (`@` for the zone), TXT value, all TXT values that should currently exist under this name |
| `cert.pem`, `cert.chain`, `cert.fullchain`, `cert.key`, `cert.fullchain_key`, `cert.name`, `cert.slug`, `cert.cn`, `cert.serial`, `cert.sha256`, `cert.sha1` | targets only |
| `run.timestamp`, `run.timestamp_compact`, `run.date`, `run.unix` | time of the run (e.g. for unique object names) |
| `item` | current line of `foreach` |

- **Fallback:** `{{cfg.cert_name ?? cert.slug|url}}` uses the second value when the first is empty.
- **Repetition:** `{{#each rec.values|,}}"{{item|jsonpart}}"{{/each}}` outputs every line, separated by `,`.
- **Filters:** in the path `url`, `urlpath`, `form`; in headers `raw`, `b64`, `url`, `form`, `range`; in the body `json`, `jsonpart` (JSON-escaped without quotes), `b64`, `url`, `form`, `xml`, `txtlist`, `pem`.
- **Braces:** `}}` is reserved for placeholders; write closing JSON braces in a body as `} }`.

## 6. Building, testing and publishing your own modules

```bash
autocert-cli module-check module/                     # the server's rules, lists every step
autocert-cli module-test module/                      # runs module.test.json against a mock server
autocert-cli module-keygen publisher.key              # once; prints the public key
autocert-cli module-sign publisher.key module/module.json
autocert-cli module-pack module/ dist/                # dist/<id>.zip
autocert-cli module-catalog dist/                     # dist/catalog.json for your own catalog
```

`module.test.json` describes test cases: action, field values, mock server responses and the expected calls (method, path with query, headers, body). Certificate values and the time are fixed so the expectations stay stable. Every module in the official repository has examples.

Operators add your public key in the *Publisher keys* tab. For the GitHub import attach the ZIP as asset `autocert-module.zip` to a release; for your own catalog put `catalog.json` and the ZIPs in one directory and enter its address as the catalog address.

Generic examples: `docs/examples/module-dns-generic-rest/` (DNS) and `docs/examples/module-target-generic-rest/` (target with sign-in, token and upload). Both run in the end-to-end suite (`make e2e`).
