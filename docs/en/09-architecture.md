# 09 – Architecture & Security Concept

This chapter shows how AutoCert is built: which services run on which ports, how keys are protected, how tenants stay apart and how an order travels from request to deployed certificate. Chapters 1–8 are enough for operation; this one explains the reasons behind them.

## 1. Building blocks

AutoCert is **one program** (`autocert-server`) with an embedded web UI and an embedded SQLite database. Alongside it come the command line `autocert-cli` and the `autocert-agent` for Windows and Linux.

```diagram architecture
                  Admin PC        ACME clients     Agents         all clients
                     | :8443         | :8444         | :8446 mTLS   | :8080 HTTP
+-------------------------------- autocert-server ---------------------------------+
|  Admin UI & API     Internal ACME / EST   Agent API          CRL / OCSP / CA certs |
|  ------------------------------------------------------------------------------  |
|  Core: scheduler · PKI · ACME client · deployment · monitoring · audit · modules  |
|  Vault (envelope encryption)  ·  SQLite  ·  encrypted backups                     |
+----------------------------------------------------------------------------------+
        | 443 outbound                   | push (API, SSH, WinRM)
   [Public CA, DNS API]             [Systems in your network]
```

| Building block | Task |
| :--- | :--- |
| **Scheduler** | Renews due certificates, retries failed deployments, checks endpoints, CAA records and agents, refreshes revocation lists. |
| **PKI** | Root and sub-CAs, certificate profiles, serial numbers, CRL and OCSP. |
| **ACME client** | Orders public certificates via DNS-01 (chapter 3). |
| **Internal ACME/EST server** | Issues certificates to internal clients and devices (chapter 4). |
| **Deployment** | Built-in connectors (SSH, WinRM, webhook), extension modules and jobs for agents (chapters 5, 8). |
| **Monitoring** | Checks certificates live on the systems, raises incidents and alerts (chapter 6). |
| **Audit** | Every change goes into an HMAC-protected hash chain (chapter 6). |

## 2. Separate listeners

Every purpose has its own port with its own HTTP server. An endpoint is registered only where it belongs – the admin API simply does not exist on the ACME port.

| Port | Protocol | Content | Protection |
| :--- | :--- | :--- | :--- |
| `8443` | HTTPS | Web UI, admin and CLI API | IP allowlist, sign-in, MFA, rate limit, brute-force guard |
| `8444` | HTTPS | Internal ACME server, public ACME proxy, EST | IP allowlist, EAB or network and domain binding, quotas |
| `8445` | HTTPS | Windows auto-enrollment (optional) | only active when the module is switched on |
| `8446` | HTTPS + mTLS | Agent API | client certificate required, bound to the agent ID |
| `8080` | HTTP | CRL, OCSP, CA certificates | read-only, cached, rate limit |

Revocation lists and OCSP deliberately use plain HTTP (RFC 5280): a client that checks revocation while setting up TLS could not otherwise load the list over TLS.

## 3. Keys and secrets

- **Envelope encryption:** Each tenant has its own data key (DEK). It encrypts private keys and credentials with AES-256-GCM; the master key (KEK) encrypts the DEK. The KEK is a file or Docker secret outside the database (`AUTOCERT_MASTER_KEY_FILE`), so AutoCert starts again without intervention after a restart.
- **Root CA locked:** The private key of an own root CA is additionally protected with a passphrase (Argon2id) and stays locked in normal operation. It is unlocked briefly only to issue or renew a sub-CA.
- **Never in responses:** The API never returns encrypted fields. Private keys can only be exported with a dedicated permission, and every export is in the audit log.
- **Backups:** always encrypted with a password (Argon2id + AES-256-GCM), whether field encryption is switched on or not (chapter 2).
- **Agent updates:** Only the release pipeline signs agent programs; the private key is a GitHub secret and never on an AutoCert server. The agent checks with its built-in public key and downloads only from its own server over mTLS. Whoever takes over the server can at most bring agents to an official newer release, but cannot distribute own code (chapter 5).

## 4. Tenants and permissions

Every data access carries a scope (tenant, role). The repository checks it on every read and write; data of another tenant is invisible to tenant roles. Roles and permissions are fixed (super admin and auditor globally; tenant admin, deploy operator and auditor per tenant); sensitive actions such as exporting private keys or active probing have their own permission.

Sign-in is local (password policy, TOTP), via Active Directory (LDAPS) or Microsoft Entra ID (OIDC). Sessions are short-lived and become invalid as soon as security-relevant data of the person changes.

## 5. Flow: wildcard certificate for a network without VPN

The example connects chapters 3 and 5: a public wildcard certificate is validated through a CNAME-delegated challenge zone and deployed to a firewall in a customer network by a site relay agent.

```diagram order-flow
Preparation (once): _acme-challenge.customer.com  CNAME  _acme-challenge.customer.acme-zone.com

 1. AutoCert  -> challenge zone : set TXT record (DNS API)
 2. AutoCert  -> public CA      : order *.customer.com, trigger the challenge
 3. CA        -> DNS            : follows the CNAME, reads the TXT record
 4. CA        -> AutoCert       : certificate and chain
 5. AutoCert                    : store the key encrypted, create a job for the agent
 6. Agent     -> AutoCert :8446 : fetch the job (outbound, mTLS)
 7. Agent     -> firewall       : install the certificate locally via its API
 8. Agent     -> AutoCert       : report the result; audit entry, status in the UI
```

The agent needs neither internet access nor inbound ports, and the firewall credentials leave AutoCert only encrypted inside the job, which is deleted after the acknowledgement.

## 6. Deliberate decisions

- **One program, embedded database:** little operational effort, one backup covers everything. The state is written as a whole per change – enough for thousands of certificates, not meant for high-load scenarios.
- **Vendor integrations as modules:** firewalls, load balancers and cloud APIs are declarative, signed modules instead of Go code (chapter 8). Built in stays only what needs more than HTTPS (SSH, WinRM, agent, RFC 2136).
- **Agent instead of stored admin accounts:** For domain controllers, Exchange and other tier-0 systems AutoCert stores no credentials; the local agent does the work (chapter 5).

The original planning decisions are recorded in [design-decisions.md](./design-decisions.md).
