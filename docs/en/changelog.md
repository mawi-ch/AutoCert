# Changelog

All notable changes to **AutoCert** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/) (currently **Alpha `< 1.0`**).

---

## [Unreleased]

### Changed
- **Offline import of the agent programs:** The hint under *System › Security & backup* links the GitHub release page of the server version and names the files under "Assets".

## [0.9.14-alpha] – 2026-12-18

### Changed
- **Manual restructured:** Chapters are numbered 1–9 throughout. The outdated architecture and implementation plan has been rewritten as chapter 9 "Architecture & security concept"; the design interview is now `design-decisions.md` and, as background, not part of the manual.
- **Consistent look:** All pages use the full width like the lists; form fields sit in two or three columns instead (also Windows AD, sign-in & SSO, my account, backup, order certificate, one-off check, setup). Buttons share one size and style everywhere, save sits on the right; status colours (ok, warning, error) come from one shared set and read well in light and dark mode; placeholders no longer use the monospace font.
- **Devices & clients tidied up:** ACME, EAB tokens, EST and Windows AD each have their own tab. EAB tokens are a list; a new token is created in a side panel and its HMAC key is then shown once above the list.
- **Consistent terms:** The UI, server messages and manual now say “system” instead of “target” (and “target system”) throughout.
- **More errors with cause and remedy:** Besides DNS, refused connection, timeout, sign-in and TLS, the UI now also recognizes a changed host key, a disallowed target path, a command not on the allowlist, a failed test/reload with rollback, credentials that cannot be decrypted and a full disk.
- **Deployment and publication status in the UI language:** The outcome of the last deployment (systems) and the last CRL publication (publishers) is stored as a message key and shown to each person in their language – also when an agent deployed. Agents report the key and values instead of a finished sentence; the server accepts only known deployment messages. Existing entries are not converted, their status is right again after the next deployment; agents need an update, otherwise their result appears as raw text.
- **Deleting an ACME account also deactivates it at the CA:** The account is first deactivated at the CA (RFC 8555 §7.3.6) so it does not stay active there with its contact address. If the CA cannot be reached, the account is still removed; the notice says so and the audit log records why.
- **Understandable deployment errors:** Missing settings and credentials (SSH key, WinRM user, host, paths, webhook URL), a rejected WinRM sign-in and a wrong thumbprint appear in incidents, notices and alerts in the UI language instead of English technical text. Known network errors in incidents show cause and action, the raw text can be expanded.
- **Setup and firewall matrix tidied up:** Setup shows the step without a coloured box, "Save" sits on the right, and "Next" becomes the main action only once the step is done. The firewall matrix shows a rule list with a filter and a count per direction instead of counter tiles; the arrow labels in the network diagram no longer overlap.
- **Menu ordered by daily work:** Today (formerly Dashboard), Certificates, Systems (formerly Distribution), Certificate authorities › Public / Internal, Devices & clients (formerly Client access), Monitoring; tenants, users, modules and system sit under the collapsible "Administration". "New" at the top right leads from every page to a certificate, system or agent. Calmer look in light and dark: uniform page headers, tabs as a line, wider content on large monitors.
- **"Today" as a work list, certificates with a lifeline:** Instead of counter tiles, "Needs you" shows only what needs a person (failed renewals and rollouts, expiries without automation, offline agents, unhealthy endpoints, open incidents) with cause, action and a direct button. A lifeline shows each certificate's lifetime, planned renewal and the rollout state of its systems. The certificate detail and the import open as a side panel next to the list; agents are registered in a side panel too. Known connection failures appear as cause and action, identical timeline entries are collapsed. The "Expiring soon (≤ 21 days)" tile is gone – it counted with lifetime-dependent thresholds and therefore seemed to show too few.
- **Uniform look on every page:** PKI, public certificates, monitoring, devices & clients, administration, account, help and dialogs now use the same colours for surfaces, lines and text as the new views, in light and dark. Primary actions use the one action colour everywhere instead of partly green, partly blue. Fixed on the way: table headers in the PKI overview and the audit log had a dark line in light mode, and the instructions for setting up two-factor sign-in were hard to read in light mode.
- **Firewall notice only when it applies:** Renewing, revoking, importing and activating a sub-CA no longer show "Check firewall matrix"; instead the notice now appears when creating a CRL publisher, which needs a new outbound connection.
- **Lists first, creating in a side panel – on every page:** Monitoring (endpoints, incidents), ACME accounts, DNS providers, tenants, users, EST profiles, CRL publishers and the CA overview show the list as the main content; "New …" sits in the list header and opens the form in a side panel. The full form for internal certificates (CSR, custom subject fields) opens as a side panel under *Internal › Issue with all options*, and so does the CA inspection. Incident and CRL publisher status is shown in words.
- **Settings and tool pages tidied up:** System (basic settings, security & backup, audit archive), SSO, AD enrollment, account, agents, "Check once", "Order certificate", EAB and creating the root and sub-CA are split into clear sections with a title, one sentence and the action in the header instead of cards inside cards. Buttons have the same size everywhere and sit on the right instead of spanning the full width; switches such as field encryption or the Windows CA module only show the action that is currently possible. The agent list comes before the explanation, the check result below the form. Notices (e.g. "Saved") appear at the top right and no longer cover buttons in the side panel. Expandable sections such as "How does an AutoCert agent work?" have an arrow that shows they can be opened.

### Added
- **Automatic agent updates:** The server distributes the signed agent programs of its own version – per agent or all at the push of a button, or automatically in the tenant's maintenance window (one agent after the other). Only the release pipeline signs the programs; the agent checks with its built-in key and downloads only from its own server over mTLS, so a compromised server cannot distribute foreign code. A super admin fetches the release under *System › Security & backup* from GitHub or imports it offline. The agent list shows why an agent cannot be updated (offline, container …) and whether an update failed. Reinstall agents up to 0.9.13 once; containers are still updated through the image. The release now also contains the Linux arm64 agent.
- **Manual with sections and diagrams:** The sections of the selected chapter are listed below it to jump to; the search offers matching sections directly. New diagrams show the lifecycle, CNAME delegation, CA hierarchy, ACME flow, connection paths, agent flow and architecture. "More" when connecting a system and the question mark on *Devices & clients* open the matching section directly. On narrow screens you pick chapter and section from a list.
- **Agent and ACME clients explained better:** Chapter 5 now shows everything the agent can do (jobs, modes, updates, troubleshooting); chapter 4 shows how an ACME order works, the limits of the public proxy and common errors.
- **New certificate step by step:** *Certificates › New certificate* (also via *New*) leads in four steps from the source (internal, public, import) through the names and issuing or ordering to the rollout to several systems. Names are checked while typing against the name constraints of the sub-CA or the allowed domains of the DNS provider; missing prerequisites (sub-CA, ACME account, DNS provider) are named on the first step with a direct link. Rare options stay in the full form.
- **Connect a system step by step:** *Systems › Connect a system* (also through *New*) guides you in five steps from the template through connection path, settings and certificate to saving with a test run. A new agent can be registered on the way; the flow shows the install steps and reports when the agent is connected. A diagram shows the path between AutoCert and the system, every step has at most one hint. The target list shows template, connection path and the last rollout status in words; pure client certificates (agent mTLS, 802.1X) are no longer offered for rollout.
- **Edit a system:** A connected system can be changed with the same steps through the pencil in the system list (`PUT /api/v1/targets/{id}`). Stored credentials are never shown; empty fields keep them. A changed connection resets the rollout status.
- **Multiple selection in the certificate list:** Roll several certificates out to their systems again at once, or set the same responsible person.
- **Quick search creates things too:** Ctrl+K offers the same entries as *New* (internal/public/imported certificate, system, agent).

### Fixed
- **Chapter 2 promised a read-only secrets folder:** `host-hardening.sh` does not mount `/opt/autocert/secrets` read-only through systemd; it only creates it with mode `0700`. The docs now describe this correctly.
- **Manual did not jump to the top when switching chapters:** A new chapter now opens at the top; links between chapters work.
- **Agents lost their connection after the container was recreated:** Without `AUTOCERT_TLS_CERT_FILE`, the server certificate and bootstrap CA lived outside the data directory and were generated again. They now default to `<AUTOCERT_DATA_DIR>/tls`. If you had not set the path, the next start creates a new bootstrap CA once; agents then need a new `ca.crt`.
- **Display error when ordering a public certificate:** A DNS provider without allowed domains caused "can't access property "length", t is null" while typing the name.
- **Short-lived certificates without automation showed up late in "Needs you":** They now appear from a fixed 21 days before expiry, as a problem from 7 days.
- **Agent status in words:** The agent list shows "Connected", "Waiting for its first connection" or "Not connected" (no heartbeat for 10 minutes) instead of `online`/`pending`; the message when rolling out through an agent names it instead of showing its ID.

## [0.9.13-alpha] – 2026-12-17

### Added
- **EST: client certificates for 802.1X:** An EST profile issues TLS server, client (EAP-TLS) or combined certificates. Existing profiles stay with TLS server.
- **EST `csrattrs`:** Devices that ask for the desired attributes before the request receive the RFC-compliant answer 204 (no requirements).
- **EST renewal with the device certificate:** `simplereenroll` accepts the device's current certificate as TLS client authentication; no password is needed then. Port 8444 optionally asks for a client certificate for this; ACME clients are not affected.

### Changed
- **IIS CCS cleans up:** PFX files of DNS names a renewed certificate no longer contains are deleted – only if they hold the previously deployed certificate.

## [0.9.12-alpha] – 2026-12-17

### Fixed
- **Modules "not signed" after a restart:** The module manifest was re-formatted on save, so its signature no longer matched after every restart. This also skipped newer bundled versions and bulk activation. The manifest is now stored unchanged; affected official modules are restored from the bundled packages at startup. Reinstall modules that are not bundled in the same version.
- **Agents lose their connection after the yearly renewal of the server certificate:** The self-generated server certificate was reissued with a new key, and agents only knew the old one. A bootstrap CA constrained to the server names now issues it; agents fetch their `ca.crt` daily and learn the CA before the next renewal. Existing installations get the CA at startup.

### Added
- **Verify audit archives:** `autocert-cli audit-archive-verify <file>…` checks exported audit archives offline – hash chain, the link between consecutive files and, with `AUTOCERT_MASTER_KEY_FILE`, all MACs.
- **IIS site discovery through the agent:** When creating an IIS target, "Load IIS sites from the agent" lists the sites and HTTPS bindings of the Windows server. The choice fills in site name, host header and port (chapter 5).
- **IIS Central Certificate Store:** New agent target `agent_windows_iis_ccs` places one PFX file per DNS name, protected with the CCS password, into the central certificate store (local or share). IIS loads them itself (chapter 5).
- **EST server (RFC 7030):** Devices such as switches, access points and printers get certificates via `/.well-known/est/<label>/` on `:8444` (`cacerts`, `simpleenroll`, `simplereenroll`). Per profile: sub-CA, validity, allowed domains, own user with a generated password (chapter 4).
- **dns-persist-01:** The public ACME client uses a persistent `_validation-persist` record when the CA offers it (drafts -01 to -03, recognised from the challenge object) and otherwise names the record to set once in the order log. The internal ACME server offers dns-persist-01 per draft -03 (chapters 3 and 4).

### Changed
- **Scheduled backups include certificate timelines:** The automatic `.enc` backups now also contain the certificate timelines (field `cert_events`, visible with `autocert-cli backup-extract`).
- **Steps of failed orders and DNS tests are kept:** When a new public ACME order or a DNS-01 test fails, the audit entry (`cert.public_acme_failed`, `dns.provider_tested`) now holds all steps with their times (`steps`, replaces `last_step`). Before, they were lost on a restart.

### Security
- **Outbound connections through a proxy:** With `HTTPS_PROXY`/`HTTP_PROXY`, AutoCert checks the target itself and opens the CONNECT tunnel to the checked IP. The proxy no longer resolves the name a second time, so DNS rebinding between the two lookups is no longer possible. Targets only the proxy can resolve are still passed to it by name.

---

## [0.9.11-alpha] – 2026-12-17

### Security
- **Go 1.26.12:** Binaries and images are built with Go 1.26.12; 0.9.10-alpha contained three `net/http` vulnerabilities from Go 1.26.11 (GO-2026-7049, GO-2026-7051, GO-2026-7052).
- **ARI explanation URL:** The `explanationURL` from a public CA's ARI response is only kept as an absolute http(s) URL. Before, any value ended up unchecked as a link in the certificate view (e.g. `javascript:`).
- **Targets:** Creating a deployment target now requires `certs:export_key`. A `DeployOperator` could previously create a webhook target pointing to its own server and receive the private key of any certificate in the tenant.
- **Audit log:** Failures that unauthenticated clients can trigger (blocked logins, failed agent mTLS, Entra callback errors) are only audited a few times per source address and lockout window; a blocked login is audited once when the lock starts. Before, every such request added an entry and the audit log could be grown without limit.
- **Outbound HTTP behind a proxy:** With `HTTP(S)_PROXY` set, the SSRF guard only saw the proxy address. Targets are now resolved and checked before the request is handed to the proxy (webhooks, modules, CRL publishers, alerts, ACME, agent relay).
- **Internal ACME:** The hourly issuance quota of an account can no longer be exceeded with parallel finalize requests; account updates no longer race with parallel requests of the same account.
- **Password confirmation:** Blocked attempts are no longer audited per request; the failure that starts the lock is.
- **IPv6 lockouts:** Brute-force protection, password confirmation and the audit throttle count IPv6 sources per /64 prefix (like the rate limiter). A client with its own /64 can no longer escape a lockout by rotating addresses.
- **Agent installers:** A malformed target configuration aborts the deployment. Before, it was ignored and an IIS target silently fell back to "Default Web Site" – it could change the binding of the wrong site.
- **IIS without SNI:** An IIS target (agent or WinRM) without host header is rejected when another target without host header on the same server and port has a different certificate. Without SNI all sites share `0.0.0.0:port`, and each deployment would have overwritten the other site's certificate.

### Changed
- **Backups include certificate timelines:** The password-protected backup download now also contains the certificate timelines, and `autocert-cli backup restore` restores them with their original times. Older backups without timelines can still be restored. When a new public ACME order fails, the audit entry also records the last step reached (`last_step`).
- **Audit storage:** The audit chain is stored in its own SQLite table `autocert_audit` (one row per entry); each save appends only new entries instead of rewriting the whole chain. Existing data is moved once at startup.
- **Deployments are retried:** Each target records which certificate its last successful deployment installed (`deployed_cert_id`, `deployed_thumbprint`). When it differs from the assigned one – failed deployment after a renewal, or a new assignment – the scheduler rolls it out again with backoff (15 min → 1 h → 4 h → 12 h). Targets never deployed are left alone. Agent jobs that expire or cannot be delivered now mark their target as failed instead of leaving it on "queued_for_agent" forever.
- **Parallel renewal:** Due certificates are renewed in up to four parallel runs; one slow order (DNS propagation, deployment) no longer holds up the others. Orders over the same DNS provider still run one after another so they cannot delete each other's TXT records.
- **IIS: remove the replaced certificate (optional):** New option on IIS targets (agent and WinRM). After rebinding, the previously deployed certificate and its key are deleted from `LocalMachine\My` if AutoCert imported it and no HTTPS binding still uses it. NPS targets take the previous thumbprint automatically when none is configured.

### Added
- **Archive the audit log:** Under *System → Audit* a GlobalSuperAdmin exports old audit entries as a JSON file and then removes them from the database with their password. A signed checkpoint keeps the shortened chain verifiable; deleting entries at the start without the key is detected (chapter 6).
- **Certificate timeline:** Every certificate has a lasting timeline across all its renewals (*Certificates › Details › Targets & Lifecycle*): ACME order steps – now also for automatic renewals –, renewals and failures, ARI window changes, deployments per target and revocations. Stored in the new SQLite table `autocert_cert_events` (at most 500 entries per certificate chain), available via `GET /api/v1/certificates/{id}/events`. Not part of backups.
- **Next renewal:** The detail view shows when the scheduler renews the certificate (threshold or point in the ARI window), failed attempts with the next attempt, and per target whether the current certificate is rolled out. The API adds `next_renewal_at` to certificates and `deployed_cert_id` and `deploy_fail_count` to targets.
- **ARI in the internal ACME server (RFC 9773):** The directory of a sub-CA lists `renewalInfo`. ACME clients such as Caddy/certmagic, win-acme, certbot or acme.sh ask for the renewal window themselves (2/3 to 5/6 of the lifetime, immediately for revoked certificates) and point to the old certificate with `replaces`; AutoCert links both, so the old one is no longer reported as expiring. Not for the public ACME proxy.
- **Preferred chain:** A public ACME account can name a preferred certificate chain (common name of the issuer of the topmost certificate, like certbot's `--preferred-chain`). If the CA offers a matching alternate chain (RFC 8555 §7.4.2, `Link: rel="alternate"`), it is stored; otherwise the default chain.
- **Issuer fallback:** A public certificate can have a second ACME account (*Details › Targets & Lifecycle*, `fallback_acme_account_id`). After three failed renewals in a row the scheduler orders there; afterwards the two accounts swap roles. The switch shows up in the timeline.
- **Agent status:** The agent list shows the expiry of the mTLS certificate, open and failed jobs, a hint when the version differs from the server, and the last contact in the time zone and language of the UI. `GET /api/v1/agents` adds `mtls_not_after`, `jobs` and `outdated`.
- **tls-alpn-01 in the internal ACME server (RFC 8737):** Besides `http-01` and `dns-01`, `tls-alpn-01` is offered (not for wildcards). A FortiGate, for example, can then get internal certificates directly from a sub-CA.

### Fixed
- **Agents:** New agents are stored with their creation date (`created_at` was `0001-01-01`). The agent list no longer shows a last contact for agents that never connected.

---

## [0.9.10-alpha] – 2026-12-11

### Added
- **Extension modules:** Bulk actions to download all catalog updates (`POST /api/v1/modules/catalog/update-all`) and approve signed pending updates in one batch (`POST /api/v1/modules/activate-pending`).
- **Internal PKI & revocation architecture:** Sub-CA revocation (`POST /api/v1/pki/cas/{id}/revoke`), manual Root CRL refresh (`POST /api/v1/pki/cas/{id}/refresh-root-crl`) with scheduler expiry alerting, sub-CA EKU purpose restrictions (`tls_server`, `tls_client_ad`, `code_signing`), extended Name Constraints (excluded DNS, IP CIDRs, email) enforced pre-issuance, `Ed25519` parity for Root & Sub-CA, external PKCS#10 CSR signing in the UI (`POST /api/v1/certificates/internal/csr`), CRL `IssuingDistributionPoint` (RFC 5280 §5.2.5), and optional delegated OCSP responder (`id-kp-OCSPSigning` + `id-pkix-ocsp-nocheck`, `POST /api/v1/pki/cas/{id}/ocsp-responder` with automatic scheduler rotation).
- **Internal ACME server (RFC 8555) & proxy:** Added `revokeCert` (§7.6, via account `kid` or certificate key `jwk`) and `keyChange` (§7.3.5), plus optional per-proxy EAB `acme_account_id` override (e.g. Staging vs. Production on the same DNS provider).
- **Central operational server log:** Added bounded in-memory ring buffer (`internal/applog`), `GET /api/v1/system/logs`, `POST /api/v1/system/logs/clear`, and *System › Server log* UI tab (restricted to `GlobalSuperAdmin`/`GlobalAuditor`).
- **Public ACME revocation:** Real RFC 8555 §7.6 `revokeCert` call against the public CA (fail-closed) when revoking `public_acme` certificates.
- **Public ACME 2026+ (47d/6d ready):** ACME Renewal Information (ARI, RFC 9773 `renewalInfo` + `replaces` with jittered renewal windows & modal banner), ACME Profiles (`meta.profiles` selector on orders), optional per-DNS-provider `allowed_domains` restrictions, and proportional monitoring/expiry thresholds (`min(21d, lifetime/3)` / `min(7d, lifetime/6)`).
- **Revamped Certificate & CA Inspect Modal:** Five structured tabs (Overview & Checks, X.509 & Extensions, Certificate Chain, Targets & Lifecycle, Export & PEM) with SPKI pin, DANE TLSA (`3 1 1`), SHA-1, SKI/AKI, typed SAN chips (`DNS`, `IP`, `Email`, `URI`, `UPN / AD-SID`), Basic/Name Constraints, PKINIT KDC EKU, embedded CT SCT count, live online OCSP check, `.cer`/`.chain.pem`/`.p7b` exports, PQC-readiness / hybrid PQC badges, configurable `renew_before_days`, expanded vault search + inactive filter, and a dedicated CA Inspect modal.

### Fixed & Hardened
- **TLS & PQC (Go 1.26):** Removed restrictive `CurvePreferences` override so `X25519MLKEM768` hybrid key exchange is enabled on all HTTPS listeners; isolated `hardenedTLS.Clone()` per server; enforced TLS 1.3 for agent mTLS; fixed bootstrap TLS cert serial (159-bit positive), IP SAN placement, 365-day validity, atomic writes, and zero-downtime `GetCertificate` hot-reload.
- **Public ACME, DNS-01 & CAA:** Added exponential renewal backoff (`15m → 1h → 4h → 12h`) with `Retry-After` handling on `429`; enforced strict Base64 EAB HMAC validation and scrubbed EAB secrets after account registration; required TSIG on `rfc2136` by default (`fudge <= 300s`); required `https://` + timestamp signatures on webhook DNS solvers; wired split-horizon DNS servers, `caaIssuers`, RFC 8657 `accounturi`, and DNSSEC `SERVFAIL` handling into `checkAlias` and daily CAA checks.
- **Operations, Agent & Container Hardening:** Changed `autocert-agent --check` to call mTLS-protected `GET /agent/v1/{agentID}/ping` instead of `/healthz`; upgraded agent mTLS renewal to local CSR signing (keeping private keys on the agent) with `RootCAs` reload & `NoRedirects`; guarded M365 Graph calls with `netguard`; cached parsed listener IP allowlists; added `X-Content-Type-Options: nosniff` on `:8444–:8446`/`:8080`; added configurable HSTS `includeSubDomains`; added `--healthcheck`, digest-pinned base images, `TARGETARCH` support, and resource limits to Docker; tightened UFW rules for `:8446`/`:8080` and read-only `/opt/autocert/secrets` in systemd.
- **Cryptography & Vault:** `EnvelopeVault` rejects `v=0` plaintext downgrades while DB encryption is enabled, derives subkeys with `crypto/hkdf` (with legacy fallback for existing records), binds KDF parameters into GCM AAD in portable backup v4 (while preserving v3 restore), and supports offline master KEK rotation via `autocert-cli rotate-kek`; PFX exports require >= 12 characters with 100,000 PBKDF2 iterations; `winps` defaults to FIPS-compatible `pkcs12.Modern` (with an optional legacy PFX toggle).
- **AD auto-enrollment & internal ACME server:** Blocked shared GPO provisioner from `ad_user` (ESC1 mitigation), made LDAPS SID lookup fail-closed and require `entryCount == 1`, fixed GPO script so only self-signed roots publish to `RootCA`; bound EAB tokens to the registered JWK thumbprint and added `allow_wildcards`, expiry & hourly quotas; restricted HTTP-01 redirects to policy domains; rejected SHA-1 CSRs and RSA keys > 8192 bits.
- **Monitoring, CRL & OCSP:** TLS probes verify real certificate chains (`ChainValid`) and hostnames; `renewed` certificates are excluded from expiry monitoring metrics; O(1) OCSP serial index, CRL pruning (>30 days past expiry), demand-driven CRL refresh, and OCSP miss-burst rate limiting.
- **Extension modules & UI:** Centered the "Install manually" dialog (`m-auto`), filtered active Sub-CAs in issuance selectors, added Copy/Download `.csr` actions, color-coded CA status badges, and fixed empty chain handling (`"chain": []`) when inspecting self-signed Root CAs.

---

## [0.9.9-alpha] – 2026-12-10

### Added
- **Agent lifecycle, site-relay & monitoring:** Automatic mTLS certificate renewal (`POST /agent/v1/{agentID}/renew` with zero-downtime hot reload), agent offline detection with incident/recovery and Prometheus metrics (`autocert_agents_*`), site-relay support for `tls_probe` and CRL publishers (`relay_agent_id` in UI with `queued_for_agent` status tracking), `--mode`/`--allowed-relay-cidrs`/`--check` flags, HTTP proxy support, Windows log rotation, and `linux/arm64` agent binary builds.
- **Extended DNS-01 & target options:** `agent_linux` supports `combined_pem_path` and `test_command` rollback; `agent_windows_rds` exposes `roles` in the UI; SSH templates expose `host_key_fingerprint`; EAB snippets add `acme.sh` and wildcard handling; DNS provider templates support `type`, `default`, and `hint`.
- **Module engine & seed catalog:** AWS SigV4 signs all `x-amz-*` headers (including `X-Amz-Target` for AWS ACM); bundled seed modules updated to `AutoCert-Modules v0.2.0`.

### Fixed
- **RFC compliance & interoperability:** Base64URL thumbprints in JWS/EAB (RFC 7638/8555), PKIX Subject/KeyUsage/SAN fixes for AD and sub-CA profiles, OCSP `KeyHash` `responderID` and consistent `thisUpdate`/`nextUpdate`, `Retry-After` headers on rate-limit/brute-force responses, and strict `Content-Type`/`Cache-Control` on ACME responses.
- **Comprehensive security hardening:** Strict AD identity binding in WinCA (ESC1 mitigation), expanded `netguard` SSRF ranges (IMDSv6, NAT64, `0.0.0.0/8`, CGNAT), keyed audit HMAC verification with tamper preservation and CEF escaping, hardened HAProxy/SSH/WinRM shell execution, Argon2id concurrency bounds, webhook sealing, domain-separated global secrets DEK, OIDC claim validation, hardened HTTP headers (`WWW-Authenticate`, `Cache-Control: no-store`, tighter CSP), and a React `ErrorBoundary`.
- **DNS, device & GPO scripts:** RFC 2136 updates accept Base64/hex TSIG secrets, use random TxIDs, verify response TSIG MACs, and support TCP fallback; `dnscheck` flags `SERVFAIL` as failure, follows CNAME chains, and uses the configured resolver; `winps` closes X509 stores in `try/finally`, grants `NETWORK SERVICE` key read ACLs for RDS/RDP, and matches IIS bindings strictly; GPO and NPS scripts validate `$LASTEXITCODE`, write BOM-free UTF-8, and clean up temporary files reliably.

---

## [0.9.8-alpha] – 2026-12-10

### Changed
- **Manual introduction (chapter 1):** new chapter "How AutoCert works in your network" with a network map (segments, branch with and without VPN, firewall), an overview of all connections, access control on two levels (segmentation firewall and IP allowlist per port), agent requirements (no internet access, no inbound ports), use of standard ACME clients (certbot, win-acme, appliances; internal ACME and public ACME proxy), advantages and limits, and the security features. The other chapters move up by one; their numbers now match the file names.
- **Wording:** instead of "customer network" the docs, UI and firewall matrix now speak of another network (segment, branch office, partner or customer network, even without VPN).
- **German manual uses "du":** the remaining German chapters now use the informal address, like the UI.
- **License and disclaimer:** AutoCert is licensed under the Apache License 2.0 (`LICENSE`, `NOTICE`). The README, manual (chapter 1) and sign-in page state that many functions have not been tested and that all liability is excluded to the extent permitted by law.
- **Ready for more languages:** the language toggle, server catalogs, template translations and manual are no longer hard-wired to German/English; dates follow the selected language. CONTRIBUTING.md describes how to add a language.
- **Server messages translated:** the firewall matrix, DNS delegation check, deployment success messages, alerts (title and details) and module import errors now appear in the UI language. Alerts sent to Teams, PSA and email still use the default language (German).
- **Code comments in English:** all comments in Go, TypeScript, scripts and configuration files are now in English; this is the project standard (AGENTS.md, CONTRIBUTING.md). Log and audit messages are English as well.
- **Technical texts in English:** errors returned to ACME clients, the command line (help and output), generated install and GPO scripts, Windows service descriptions, logs, new audit reasons, technical error details as well as the PRTG channels and Prometheus HELP texts are now English. **PRTG note:** the channel names changed (e.g. `Valid certificates` instead of `Gueltige Zertifikate`) – remap existing sensors. New installations create the tenant "Default tenant".
- **Vendor integrations as extension modules:** targets (FortiGate, FortiMail, FortiPAM, NetScaler, Palo Alto, Sophos, Kemp, F5, Synology, Proxmox VE/PBS, vCenter, Azure Key Vault) and DNS providers (Cloudflare, Infomaniak, Hetzner, IONOS, Azure DNS, PowerDNS, netcup, Exoscale, deSEC, DigitalOcean) are no longer built in but signed modules from the official repository `mawi-ch/AutoCert-Modules`, updated separately from AutoCert. The key "AutoCert official" is pre-trusted; a signed first version of all modules ships with the server (works offline). On start AutoCert switches existing targets and DNS providers to the modules (sealed credentials are kept, audit entry `module.type_migrated`) and activates modules in use. SSH (NGINX/Apache, HAProxy), WinRM, the agent, webhooks and RFC 2136 stay built in.
- **New modules (untested):** targets OPNsense, pfSense, Cisco FMC, TrueNAS, VMware NSX, Kubernetes secret, HashiCorp Vault, AWS ACM, Cloudflare (custom certificate); DNS Route 53, GoDaddy, Gandi, Porkbun, hosttech, Infoblox WAPI.
- **Module engine extended:** conditions (`when`), loops (`foreach`), Basic, AWS SigV4, Exoscale v2 and OAuth2 client-credentials auth, new filters and selectors in `extract`; modules also run through site relay and the agent. New CLI commands `module-test`, `module-pack` and `module-catalog`.
- **Catalog:** the *Extension modules* page is redesigned (tabs Installed, Catalog, Publisher keys; filters, detail panel, manual installation as a dialog). The catalog is loaded from the latest release; its URL can be changed for mirrors/air gaps (`GET/PUT /api/v1/modules/catalog`, `POST /api/v1/modules/catalog/{id}/install`). Without a connection the bundled catalog is used. Target and DNS forms place modules in their category and link to the catalog.
- **Windows DNS through the agent:** new built-in DNS provider that sets the TXT record through an agent job (`Add-/Remove-DnsServerResourceRecord`) on a Windows DNS server – no TSIG, no inbound ports.
- **Migration notes:** Azure DNS: enter the app registration credentials (tenant ID, client ID, secret) again. PowerDNS requires HTTPS; the field `server_url` is now `base_url` (renamed automatically); the old "Infoblox" type always spoke the PowerDNS API and becomes the PowerDNS module – real Infoblox uses the new Infoblox WAPI module. The "VMware ESXi" target is removed (it was broken) – use vCenter or SSH. Exoscale needs the new required field "Zone (domain)"; the built-in driver was broken. Modules start at version 0.1.0 and get 1.0.0 only once they have been verified against a real system.
- The example modules under `docs/examples/` for Palo Alto, deSEC and DigitalOcean are removed; they are official modules now.

### Fixed
- The LDAP CDP publisher now binds to the directory (simple bind over LDAPS) and replaces the CRL with an LDAP modify; the bind was missing before.
- Agent jobs can only be created for agents of the caller's own tenant.
- **Security & tenant isolation hardening:** Windows CA (`:8445`) enforces template/SID flags, `BasicConstraints CA=FALSE`, minimum 2048-bit RSA keys, and brute-force protection; `SSHWebserverConnector`/`HAProxyConnector` enforce command allowlists and `ValidateConfig`; secrets in CRL publishers (`CredentialsSealed`), alert channels (`TicketHMACKey`, `M365ClientSecret`), and Entra SSO (`EntraClientSecret`) are now sealed in SQLite and migrated atomically on encryption-mode toggles (alongside TOTP secrets and agent jobs).
- **SSRF, DoS & authentication protections:** Unified `netguard` IP filtering across extension modules, webhooks, CRL publishers, ACME HTTP-01, and DNS checks (plus SMTP CRLF sanitization); MFA re-setup is blocked with `409` while TOTP is active and secret/recovery changes bump `TokenVersion`; hardened ACME nonce caps, double-finalize locking, and CSR key strength, OCSP nonce length/rate limits and batch size caps, Entra OIDC `state` cookies and immutable `oid` binding, IP password-spray protection, Argon2id concurrency bounds, `ActivateExternalSubCA` public-key verification, and fail-closed IP allowlists.
- **Agent, scheduler & i18n:** `agent_linux` restricts certificate paths to allowed directories and rejects symlinks; Windows PowerShell installers pass temporary PFX data via environment variables and stdin instead of CLI arguments, `NTDS\My` writes to the actual NTDS service store, and `agent_update` enforces OS/arch matching, anti-downgrade checks, and mTLS host separation; fixed scheduler dedup keys and renewal locks, remaining UI/backend i18n leaks and `check-i18n.mjs`, split `release.yml` into least-privilege build/sign jobs, and enabled `go mod verify` and port `8446` in the `Dockerfile`.
- **Native SSH/SCP, store maintenance & web UI:** `SSHWebserverConnector`, `HAProxyConnector`, and the `sftp_scp` CRL publisher now use native `golang.org/x/crypto/ssh` (with optional `host_key_fingerprint` pinning and `netguard`, working in distroless containers without `ssh`/`scp`); agent heartbeat persistence is throttled to 5 minutes, finished agent jobs (7 days) and resolved incidents (30 days) are pruned automatically, and `CreateTenant` returns an isolated copy. The frontend cancels stale requests via `AbortController`, surfaces target/monitoring load errors, adds accessible `<Field>` labels in SSO and CRL publisher forms, deduplicates file downloads, and splits views with `React.lazy`; added unit tests for `sshutil`, `deploy`, `connectors`, `config`, and `store`, plus updated README links and SBOM table.

---

## [0.9.7-alpha] – 2026-12-09

### Changed
- **Handle expiring certificates faster:** a filter “Expiring soon (≤ 21 days)” in the certificate list (`#/vault/expiring`), which the dashboard tiles “Expiry warning” and “Critical” now open. Renewable certificates that expire soon get a “Renew” button in the list (opens the detail view with the revocation delay). The API certificate list now includes `renewable`. “Connect a target or agent” counts as one step in both setup tracks; Escape closes the “New certificate” menu.
- **Windows agent as a service in one command:** `autocert-agent --service install|uninstall|status` sets the agent up as a Windows service (auto start, restart on failure). After registration the UI offers an install script (`install-agent.ps1`, or `install-agent.sh` with systemd) that embeds certificate, key and CA – no credentials needed. The issuing CA is selected automatically when there is exactly one; the target form only offers matching agents.
- **Windows without an agent (WinRM):** new target “Windows Server via WinRM” over HTTPS (5986) with NTLM sign-in (user and password, stored sealed) and optional fingerprint pinning. The certificate is sent as a PFX with a one-time password and imported into `LocalMachine\My`, optionally bound to IIS or RDP. Replaces the non-working “WinRM JEA” template. New dependency `github.com/Azure/go-ntlmssp`.
- **Clearer navigation:** “ACME for clients” and “Windows AD / GPO” are combined under *Client access*, “Users” and “SSO” under *Users & sign-in*, the firewall matrix is *System › Network & firewall*, the TLS scanner is *Monitoring › Check once*, the account opens from the name at the top right. “Setup” shows in the menu with its progress while it is unfinished. Old addresses redirect.
- **Tidier forms:** public certificates in the order account → DNS → order; DNS provider form and CNAME calculator on demand; system settings in sections; custom CRL URLs of the sub-CA and explanatory diagrams collapsed; dashboard with the “New certificate” menu and separate tiles for critical certificates and unhealthy endpoints. Wording unified and wrong references fixed.
- **Prominent warnings for far-reaching settings:** a CRL/OCSP base URL on localhost, required restarts and address warnings appear as a clear callout with an action (also on the dashboard). Saving changes to the CRL base URL, admin access or switched-off modules asks for confirmation; the CRL URLs of existing CAs are collapsed when they are defaults and come with a copy button.
- **Certificate checks:** the detail view checks chain, validity, matching private key, key strength, revocation URLs and revocation status, shows all details (SANs, usages, CDP/OCSP/AIA) and the chain with fingerprints. Optionally "Check CRL online" fetches the listed CRL (permission `monitoring:probe`). New API `GET /api/v1/certificates/{id}/inspect`.
- **Agent as a container:** after registration a `docker-compose.yml` with embedded certificates is offered; build the image with `docker build --target agent`. Meant as a relay into other network zones and for writing files into volumes (manual chapter 5).
- **Wording and help:** consistent terms (issuing sub-CA, ACME account, deploy, certificates), jargon moved from labels into hints, step-by-step help per DNS provider, field hints in target templates, help for ACME presets (staging, production, EAB) and CRL publishers. Target and DNS templates are shown in English in the English UI.
- **Convenience:** quick search with Ctrl+K (pages, certificates, targets, CAs); the "?" opens the manual chapter for the current page; certificate details show "Deployed to" and "Deploy to target" (also after an order, with the certificate preselected); "Renew all" in the "Expiring soon" filter; consistent copy buttons.

### Fixed
- Agents (script, service, container) now trust the server's TLS certificate; previously the connection failed with "certificate signed by unknown authority" when the server used its own certificate.
- A target's deploy status via an agent no longer stays at "waiting for agent" forever but shows the job's result.

---

## [0.9.6-alpha] – 2026-12-08

### Changed
- **UI focused on daily operations:** the certificate list shows the remaining lifetime in colour and sorts by expiry; states and types are translated; cards on phones. "New certificate" leads to internal issuance, public order or import from one place. Warning before issuing while the revocation-list URL points to localhost. Dashboard: key figures on top and clickable, "Expiring next" instead of the port overview, collapsible "First steps". Page titles match the menu, uniform headers, shorter subtitles; target and monitoring forms on demand, monitoring form with visible labels.
- **Extension modules:** targets and DNS-01 providers can be added without a release as a declarative module (`module.json`, no code) – by ZIP upload or from a GitHub release. Strict checks (fields, placeholders, paths, one host, size and time limits), optional Ed25519 signature with trusted publisher keys, a review page with every call; active only after a superadmin approves it, new versions only after another approval. CLI: `module-check`, `module-keygen`, `module-sign`. Ready-made modules in `docs/examples/`: deSEC, DigitalOcean (DNS) and Palo Alto PAN-OS (target). See the manual chapter "Extension modules".
- **Skippable first steps:** steps you don't need (e.g. deployment without an agent) can be skipped and resumed on the dashboard and in the wizard; they count as done in the progress.
- **Faster orders with several names:** all TXT records are set first and awaited on the name servers together, then all challenges are triggered. The zone is also found through resolvers that send no authority section with NXDOMAIN (e.g. Docker's 127.0.0.11) – before, the recursive resolver was asked instead of the authoritative name servers, and negative caching made the check fail. Orders with several names now delete all TXT records, not just the last one.
- **DNS server per zone (split DNS):** *System › Access points* takes one DNS server per zone; it applies to dns-01 of the internal ACME and to CAA, propagation and DNS checks. Server entries are now validated (400 for an invalid host/port).
- **No autofill for secrets:** passphrases, API tokens, client secrets and export passwords are neither filled in nor offered for saving by browsers and password managers (except at sign-in).
- **Traceable public orders:** orders run as a background job with a step log in the web UI and the server log, including the CA's reason when validation fails; history of recent orders. Before the challenge, AutoCert waits until all authoritative name servers return the TXT. Challenge zones without a dot (browser-filled values like `admin`), a missing alias CNAME and names already covered by a wildcard are reported before ordering. DNS providers can be edited and tested without a CA ("Test DNS-01"). **Breaking:** `POST /api/v1/certificates/public` answers `202 {"job_id"}`; the result is at `GET /api/v1/acme-jobs/{id}`.
- **Basic setup first:** a dedicated onboarding track asks for the server address, CRL/OCSP base URL and modules before public or internal certificates are set up; dashboard and client access warn while the address is `localhost`. **Breaking:** a changed server address (`base_domain`) only takes effect after a restart (`restart_required`); the self-generated TLS certificate is then recreated for the new name.
- **Switchable modules:** internal PKI and public ACME can be switched off – but only while no valid certificates from that source exist (otherwise 409). With the PKI switched off, the internal ACME server answers 503.
- **Root CA and sub-CA on separate pages** (`#/pki/root`, `#/pki/sub`); all CA and issuance forms have visible labels, units and help texts.
- **Alerting:** overview of the active channels, collapsible channels. The version number in the sidebar opens the changelog; the "Zero-Inbound PKI Suite" wording and the listener line are gone.
- **GUI organised by goal:** the sidebar now has Certificates, Sources (public CAs, internal CA), Client access (new "ACME for clients" page with all EAB tokens and the public proxy URLs; Windows AD/GPO), Distribution, Monitoring and Administration (SSO is now its own page). External sub-CA activation and CRL publishers moved to the internal CA. One onboarding on the dashboard with tracks for public certificates, internal PKI and security replaces the quickstart dialog. `#/<page>/<tab>` addresses make the back button and direct links work; after an order, "Deploy now" leads on, and missing steps are linked.
- **SBOM is generated instead of maintained by hand:** `make sbom` (Syft via Docker) writes `SBOM.cdx.json` with exact versions; the release workflow also attaches it to the release. If a release is created in the GitHub web UI, the workflow now uploads the files instead of failing.
- **Database: embedded SQLite only.** Docker Compose starts only the server; data lives in the `autocert_data` volume. Another backend can be added later through the `StateBackend` interface. `autocert-update.sh` backs up `/data` encrypted before updating.
- **New passwords are confirmed:** changing the password (including the forced change), creating a user and the root passphrase ask for a repeat and can be shown or hidden; on a mismatch the form does not submit.
- **Client access per source:** the "ACME for clients" page shows, per sub-CA and per DNS provider, the directory URL, the "Require EAB" switch with domains/source networks and, for the proxy, the ACME account. EAB tokens are created for a sub-CA or directly for a DNS provider's public proxy, optionally with source networks.
- **One certificate inventory:** the duplicate "Issued certificates" list under Internal CA is gone (link to the inventory). The inventory filters by source (`#/vault/internal_ca` etc.), the detail view has its own address `#/vault/<id>`.
- **Breaking – CRL, OCSP and AIA URLs per CA:** the CA table shows the effective URLs and has an editor for all three lists, also for the root CA (its URLs go into the sub-CA certificates). Custom URLs now **replace** the default derived from the global base URL instead of adding to it; if you want both, enter both. The default AIA is `<base>/ca/<slug>.crt`; the CRL listener (:8080) serves CA certificates at `/ca/<slug>.crt` (DER) and `.pem`. Only absolute http(s) URLs are accepted, plus ldap for CRL.
- **Ports shown honestly:** the firewall matrix and the ACME URLs in the GUI use the stored ports. As long as they differ from the running server, the matrix (`restart_pending`), dashboard and System show a hint "restart required; in Docker also adjust the port mapping" (`restart_required` in `/api/v1/system/info`).
- **Clearer alerting:** one card per channel (Teams, SMTP, Microsoft 365, ticket webhook) with status, help text and its own test button (`POST /api/v1/monitoring/alerts/test` with optional `channel`). A section explains when alerts are sent.
- **Step-by-step wizards:** the onboarding tracks open `#/wizard/<track>/<step>` with embedded forms and help texts. The "Internal PKI" track starts with the CRL base URL and includes a test certificate, the "Security" track includes alerting. When creating a root CA, the GUI warns while the base URL still points to localhost.
- **Firewall matrix:** the Windows CA port comes from the configuration instead of a fixed 8445. The listener key `enroll_acme_mtls` in `/api/v1/system/info` is now `enroll_acme` (port 8444 is not mTLS).

### Security
- **Breaking – precise EAB domain patterns:** `nas*` was a plain prefix match and also allowed `nas.evil.com`. Allowed now: exact names, `*.example.com` (subdomains, not the domain itself), a wildcard in the first label only (`nas*.example.com`) and `*`; other patterns are rejected when saved. Stored patterns like `nas*` now only match single-label names.
- **Input validation:** slug, CN/O/OU, country, algorithm, lifetimes and SANs are validated when creating CAs and issuing (400 instead of silent correction, e.g. unknown algorithm → P-256 or dropped IP SANs).
- **Standards:** KeyUsage `KeyEncipherment` only for RSA; serial numbers are never 0; OCSP echoes the nonce (RFC 8954), sets the revocation reason, checks the issuer hash (otherwise `unauthorized`) and answers every request in a list; ACME rate limits answer with `urn:ietf:params:acme:error:rateLimited`.
- **ACME server hardened according to RFC 8555:** JWS signatures and nonces are verified (previously only decoded – anyone who knew an account ID could order as that account). Accounts are bound to their sub-CA or proxy; order, authz, challenge, finalize and certificate download belong to the ordering account. CSRs must contain exactly the order's names (no IP/e-mail SANs), expired EAB tokens are rejected, revocation takes effect immediately. New are the resources `acct`, `order` and `chall` that clients such as certbot/lego need, with real `http-01` validation.
- **Public ACME proxy tenant-safe:** an EAB token is only valid for the DNS provider it was issued for, and the provider must belong to the token's tenant.
- **Breaking:** internal sub-CAs now require EAB by default (previously accounts without EAB were allowed without restriction). Proxy EAB tokens are now created for a DNS provider instead of a sub-CA.

### Added
- **Internal ACME with `dns-01`:** authorizations offer `http-01` and `dns-01`, wildcards via `dns-01` without pre-authorization. The DNS server for the check is configurable in *System*. `http-01` only follows redirects to port 80/443, at most 10.
- **Internal ACME server accounts survive restarts.**
- **Renew with the same values** (`POST /api/v1/certificates/{id}/renew`): a new certificate with the same CA, profile, names and lifetime; targets are moved over and redeployed; the old one can be revoked after n days (`superseded`).
- **Alerts** for expiring certificates, failed renewals and failed deployments; they resolve themselves on success.
- **Password-protected backup download** (*System › Security*, superadmin): one `.acbk` file with state, audit chain and master key (Argon2id + AES-256-GCM). Restore offline with `autocert-cli backup-restore` (chapter 02).
- **DNS check:** CAA (RFC 8659), DNSSEC and name server consistency on demand when ordering; CAA additionally before every public order and daily with an alert (chapter 03).
- **Code signing:** new certificate profile and optional Authenticode signing of the Windows binaries (`make dist-windows SIGN_PFX=…`, release secrets `WINDOWS_SIGN_PFX_B64`/`WINDOWS_SIGN_PASSWORD`).
- **Optional EAB per source:** sub-CAs and public proxy providers can allow accounts without EAB – limited to domains and source networks (`PUT /api/v1/pki/cas/{id}/acme-access`, `PUT /api/v1/dns-providers/{id}/acme-access`).
- **Selectable ACME account for the proxy:** per DNS provider instead of "first account of the tenant".
- **Sign-in with AD (LDAPS) and Entra ID:** in *Users & RBAC* each account gets a source (local, AD, Entra); AD accounts sign in with their domain password (LDAPS bind), Entra accounts via "Sign in with Microsoft" (authorization code with PKCE, ID token verified via JWKS, audience, expiry and nonce). The session token is handed over via a one-time code and never appears in the URL. Accounts are provisioned in advance; there is no group-to-role mapping yet.
- **Owner and notes for all certificates:** editable in the detail view (`PATCH /api/v1/certificates/{id}`, permission `issue_cert`), shown and searchable in the inventory.
- **Key algorithm hints:** a compatibility tip below every algorithm select (ECDSA vs. RSA, ESXi, appliances, profiles such as domain controller), for CAs with a note on the whole chain.
- **`make e2e`:** end-to-end tests with Docker – AutoCert with lego, Pebble and BIND: internal ACME with/without EAB, CDP/OCSP/AIA, revocation via CRL and OCSP, public DNS-01 order and the public proxy.

### Fixed
- **Light mode:** confirmation dialogs (revoke, renew, delete …) showed white text on white because they inherited the dark text colour of `<body>`. Light accent and grey shades (e.g. amber warnings) are darkened in light mode; all text reaches at least 3:1 contrast.
- **Automatic renewal never ran:** the scheduler only renewed status `active`, but certificates are issued as `issued`; public certificates were never renewed automatically. Both work now.
- **Public ACME proxy:** ordered with its own key instead of the client's CSR – the client received a certificate for a key it did not hold.
- **CRL refresh in the scheduler** used the tenant ID instead of the CA ID.
- **Public orders:** finalize was sent before `ready` and failed with `orderNotReady` depending on timing.
- **OCSP:** responses embedded the CA certificate without delegation; Go clients (`x/crypto/ocsp`) rejected them with "bad OCSP signature".
- **RFC 2136:** the TSIG signature of DNS updates did not follow RFC 8945 and was rejected by BIND.
- **Test alert:** always reported success; channel errors (including HTTP status codes other than 2xx) are now shown.

---

## [0.9.5-alpha] – 2026-12-08

### Architecture, Quality & Internationalization
- **Consistent web UI i18n:** All UI texts (~760 places) live type-safely in `web/src/i18n/locales/{de,en}/<namespace>.ts` (`{name}` placeholders, German fallback); `npm run check:i18n` verifies catalog parity, placeholders, usage and hard-coded text and runs in the Docker build.
- **API errors translated on the server:** New package `internal/i18n`; the web UI sends `Accept-Language`, responses contain `{"error": "<translated>", "code": "msg.…"}` with a stable code. Covers ~170 handler messages as well as errors from store, auth, PKI, deploy and probe; middleware rejections (IP ACL, rate limit) are localized too.
- **Documentation fully bilingual:** `docs/de` and `docs/en` with identical English file names; missing or abridged English chapters (00, 01, 03–07, changelog) completed; parity enforced by a test. No copied docs folder under `internal/` any more.
- **Structure:** `App.tsx` (2764 → ~640 lines) split into shell, `app/useAppState` + `useApp()` and feature views; files organised in `features/`, `components/`, `lib/`, `api/` with consistent PascalCase names. Go: `repository.go` and `listeners.go` split by domain (`repo_*.go`, `handlers_*.go`, `routes.go`, `middleware.go`, `respond.go`), server start separated from bootstrap/backup.
- **Clean-up:** removed the obsolete vanilla UI under `internal/ui/dist` and duplicate doc copies; dead code removed (`noUnusedLocals` enabled); `.gitattributes` unified to LF; `.env.example` updated; `package-lock.json` added, the Docker build uses `npm ci`.
- **Tooling:** `Makefile` (`make check`, `make docker-check`), CI pipeline (`.github/workflows/ci.yml`: gofmt, vet, staticcheck, tests, Windows builds, tsc, i18n, `npm audit`, Docker build), `staticcheck.conf`, `CONTRIBUTING.md`.

- **GUI overhauled:** responsive shell (sidebar becomes a slide-in menu below 1024 px, Escape closes it), compact top bar without wrapping chips, toasts at the bottom right (they no longer cover the navigation). Dashboard shows the current five listeners including module state (the "4-port" display was outdated) and a "Getting started" checklist. Hint in the internal CA while no active issuing sub-CA exists. Accessibility: landmarks, skip link, `aria-current`, live regions for messages, visible keyboard focus, `prefers-reduced-motion`. Fixed: horizontal overflow caused by long `<option>` texts; version display taken from `package.json` instead of being hard-coded.
- **Large views split:** PublicAcme, Vault, Targets, Monitoring, PKI and System as tab components with their own state hook and context (largest file 519 instead of 1041 lines); shell in `components/layout/` (sidebar, top bar, toasts, hint banner), sign-in in `features/auth/`, routing in `app/AppRoutes.tsx`.

### Security
- **Agent listener (`:8446`) enforces mTLS:** A client certificate is mandatory; chain verification against the tenant CAs (EKU `clientAuth`), revocation check and fingerprint binding to the `agentID`. Agents without an mTLS certificate can no longer connect; choosing an issuing CA when creating an agent is mandatory. The generated start command now points to the agent port instead of `:8444`.
- **Agent jobs:** The payload (private key, credentials) is only stored sealed per tenant, decrypted only on delivery and deleted after acknowledgement; jobs that are never fetched expire after 24 h, orphaned leases are redelivered after 10 min.
- **Sessions:** 30 min idle timeout with sliding refresh (`POST /auth/refresh`), 8 h absolute limit, server-side logout (`POST /auth/logout`). Every request checks existence, lock status and `token_version` of the account – deleting, locking, role/tenant changes as well as password and MFA changes invalidate existing sessions immediately.
- **Rate limiting is now enforced:** Token bucket per source address and listener (burst = 3 × RPS, at least 20; IPv6 per /64; CRL/OCSP ×4 because of NAT/proxies), answered with `429` and `Retry-After`. The setting takes effect immediately without a restart (as do the brute-force parameters).
- **Authentication hardened:** Passwords must pass a policy (≥ 10 characters, not the username, no common passwords); new accounts and admin password resets force a password change on the first login. TOTP MFA is recommended for administrators (a hint is shown in the account view); it can be enforced with `AUTOCERT_REQUIRE_ADMIN_MFA=true`, in which case a restricted session only allows password change and MFA setup until it is set up. TOTP codes are single-use (replay protection) and compared in constant time; MFA fails closed if the secret is missing. New one-time **recovery codes** (10, stored as hashes, regeneration with password confirmation). The TOTP secret is held server-side during setup (the client can no longer supply its own). The generated initial admin password is no longer written to the log but to `<data dir>/initial-admin-password.txt` (0600) and deleted after the first password change. Brute-force protection is tiered (IP, user+IP, user) so a single attacker cannot lock out an account on their own.
- **Backups, audit log, network edge:** Backups are now always AES-256-GCM encrypted (previously plaintext when DB field encryption was off), written atomically, verified by decryption, errors are logged and audited (`backup.failed`) and retention (`AUTOCERT_BACKUP_RETENTION_DAYS`) is applied. Audit entries carry an HMAC (key derived from the master key) so a database-only attacker can no longer recompute the hash chain; `verify` checks it. All listeners now have read/idle timeouts, header and body size limits (8 MiB, CRL/OCSP 64 KiB). Teams/ticket webhook URLs are masked in API responses. SSH/SCP connectors and the SCP CRL publisher validate user, host, port and paths and pass `--` before the target (no option injection). The agent only runs allow-listed reload commands (`systemctl reload/restart <unit>`, `service … reload`, `nginx -s reload`, `apachectl graceful`) without a shell; further exact commands can be allowed locally via `AUTOCERT_AGENT_ALLOWED_RELOAD` (`;`-separated).
- **LDAP bind (AD login/test):** correct BER length encoding for long DNs/passwords and strict parsing of the BindResponse (message ID, result code) instead of a byte-pattern search.
- **Backup tooling:** `autocert-cli backup-verify <file.enc>` checks a backup offline (decryption + authenticity, master key from `AUTOCERT_MASTER_KEY_FILE`); `backup-extract <file.enc> <out.json>` writes the decrypted snapshot (0600, never overwrites).
- **SSO notice:** the SSO settings now state what is actually active (web sign-in is local only; AD is used for Windows CA authentication and the connection test; Entra ID sign-in is not finished).
- **Windows binaries:** `make dist-windows` builds `autocert-server.exe`, `autocert-cli.exe` and `autocert-agent.exe` (Docker and `make`, UI embedded, with `SHA256SUMS.txt`); a new `release.yml` workflow attaches Linux/Windows binaries to GitHub releases for `v*` tags (unsigned). It aborts if the tag does not match the version in the code.
- **CRL/OCSP cache:** Public endpoints no longer sign on every request (CPU DoS). CRL 10 min, OCSP 5 min; revocation, the scheduler and manual publishing force a new CRL and discard the OCSP responses.
- **CRL number (RFC 5280 §5.2.3):** was always `1`; it now increases strictly monotonically per issued CRL and is persisted.
- **Brute-force protection also for "change password" and "disable MFA"** (separate counters that do not lock the login); the counter table is pruned; login timing for unknown users is equalised (no user enumeration through response time).
- **RBAC – secrets in API responses (vulnerability):** List/detail endpoints for certificates, CAs, tenants, targets, CRL publishers and agents returned the store structures raw – including `private_key_sealed`, `credentials_sealed` and the tenant `wrapped_dek`. Any reader (even `TenantAuditor`) could thereby obtain the sealed keys and bypass the export permission check; in plaintext mode (v=0) these would have been the keys themselves. The API no longer returns these fields (of `wrapped_dek` only `v` remains for the GUI).
- **RBAC – new permissions:** `certs:export_key` (private key export: only `PKIOperator`, `TenantAdmin`, `GlobalSuperAdmin`; `DeployOperator` may deploy but not download; denied attempts are audited) and `monitoring:probe` (active TLS probing of arbitrary hosts: no longer for auditors). `GET /system/settings` is restricted to global roles.
- **Probe hardening:** Link-local/multicast/unspecified targets (cloud metadata 169.254.169.254) are refused at connection time (also against DNS rebinding); the port range is validated.

### Changed
- **GUI – confirmation dialogs:** Revoking a certificate (selectable reason instead of a hard-coded "key compromise", the CN must be typed), deleting users/agents/ACME accounts (type the name), deleting targets/DNS providers/CRL publishers/monitoring entries, revoking EAB tokens, private key export and switching off DB encryption (type `KLARTEXT`). Accessible dialog (`alertdialog`, focus trap, Escape, focus on "Cancel").
- **GUI – role-aware controls:** Revoke, export, delete and scanner controls are only shown with the matching permission (display only; enforcement is in the backend).

### Fixed
- **GUI:** A wrong current password when changing it used to end the session (every 401 was treated as "expired").

---

## [0.9.4-alpha] – 2026-12-02

### Added
- **Multi-CRL URIs & Modification Warning (`ca_manager.go`, `listeners.go`, `App.tsx`):** Support for multiple comma-separated global CRL/OCSP base URLs plus optional per-CA `custom_crl_urls` (`PUT /api/v1/pki/cas/{id}/crl-urls`), live PKI engine update, and a GUI warning when changing CRL URLs (existing certificates retain their previous CDP URI until renewal).
- **Root CA Emergency Backup & Print Card (`App.tsx`):** Displays a secure backup modal right after Root CA creation with ID, Slug, CN, algorithm, toggleable passphrase, Root Cert PEM, *Copy to Clipboard*, and *Print / PDF*.
- **5-Port Listener Isolation (`:8446` Agent mTLS):** Separated Agent & Site-Relay polling (`AUTOCERT_AGENT_LISTEN_ADDR`, `BuildAgentHandler()`) onto port `:8446`, isolating it from ACME (`:8444`).
- **Public ACME Proxy on `:8444` (`acme_handler.go`, `PublicACMEView.tsx`):** Added `/acme/public/{dnsProviderID}/directory` (with EAB) so Synology DSM or `win-acme` (Exchange) can obtain public Let's Encrypt certificates via AutoCert's DNS-01 providers.
- **Extended Internal Certificate Fields & Profile (`ca_manager.go`, `ad_templates.go`, `App.tsx`):** Added `san_ips`, `key_algorithm` selector (`ECDSA-P256/P384`, `RSA-2048/4096`), `san_emails`, optional Subject/CMDB fields (`subject_org`, `subject_ou`, `subject_country`, `owner`, `notes`), and `tls_server_client` profile.
- **6 New Target Connectors (`appliances_extended.go`):** `paloalto_panos`, `haproxy`, `kemp_loadmaster`, `sophos_sfos`, `synology_dsm`, and `f5_bigip`.
- **Global & Per-Listener IP ACLs (`config.go`, `listeners.go`, `handlers_system_auth.go`, `App.tsx`):** Live-reloaded CIDR allowlists for all 5 listeners (`:8443`, `:8444`, `:8445`, `:8446`, `:8080`), defaulting to RFC 1918 + Loopback, with server-side `:8443` self-lockout protection (`HTTP 409 Conflict`).

---

## [0.9.3-alpha] – 2026-12-02

### Added
- **Native Windows & Linux Support with Pure-Go SQLite (`internal/store/sqlite.go`, `envfile.go`, `service_windows.go`, `deploy/systemd/autocert.service`):** AutoCert runs without Docker or an external database server using embedded SQLite (WAL mode, `data/autocert.db`), automatic `.env` loading, native Windows Service support (`autocert-server.exe --service install`), a `systemd` unit, and updated Chapter 1 installation docs.
- **Step-by-Step Quickstart Wizard (`QuickstartModal.tsx`):** Guided 4-step onboarding wizard shown on first login (and accessible anytime from the topbar *Quickstart* button), tailored to the user's selected goals.

### Changed
- **Cleaner PKI & DNS Views:**
  - *Public SSL / DNS (Tab 1):* Configured DNS-01 providers are now prominently displayed at the top.
  - *Internal CA:* Split into 3 clear sub-tabs (*1. CAs & Issue Cert*, *2. Root & Sub-CA Setup*, *3. Internal ACME (EAB)*).
  - *Sub-CA CSR Signing Guide (`VaultAndCRLView.tsx`):* Redesigned as 3 side-by-side cards for **XCA (GUI)**, **OpenSSL / Easy-RSA**, and **Microsoft AD CS**.

---

## [0.9.2-alpha] – 2026-12-01

### Added
- **Automated Background Scheduler (`internal/scheduler`, `App.tsx`):** Periodically runs live TLS endpoint probes (with incident alerting), internal certificate auto-renewals (with target re-deployment), and CRL refreshes — with live status and a *Run Scheduler Now* trigger under *System & Audit*.
- **Multi-User & Admin RBAC Management (`handlers_users.go`, `UsersAndRBACView.tsx`, `repository.go`):** Create/update/delete users and assign roles (`GlobalSuperAdmin`, `GlobalAuditor`, `TenantAdmin`, `PKIOperator`, `DeployOperator`, `TenantAuditor`) with strict **last-admin lockout protection** (`ErrLastSuperAdmin` / HTTP `409 Conflict`).

### Changed
- **Concise Sidebar Labels (`App.tsx`):** Shorter, cleaner navigation labels with ellipsis protection.

---

## [0.9.1-alpha] – 2026-12-01

### Added
- **Modular PKI Toggles & Port Configuration (`handlers_system_auth.go`, `App.tsx`):** Global on/off switches for all 3 PKI modules (*Public SSL & DNS-01*, *Internal CA & ACME*, *Windows AD Auto-Enroll*) plus GUI configuration for all 4 listener ports (`:8443`, `:8444`, `:8080`, `:8445`), base domain, CRL URL, rate limits, brute-force protection, and backup retention.
- **Microsoft 365 Graph OAuth2 Mail Delivery (`alerting_sensors.go`, `MonitoringAndSSOView.tsx`):** Zero-dependency OAuth2 Client Credentials email alerting via Microsoft Entra ID (`Mail.Send`) without Basic Auth SMTP.
- **Hypervisor Connectors (`hypervisors.go`, `handlers_targets_agents.go`):** Native REST API templates and deployment connectors for **Proxmox VE**, **Proxmox Backup Server**, **VMware vCenter Server**, and **VMware ESXi**.
- **3 New Visual SVG Guides & XCA GUI Hint:** Architecture diagrams for *DNS-01 (Direct API vs. CNAME Delegation)*, *2-Tier PKI Hierarchy*, and *Windows AD Auto-Enrollment (`:8445`)*, plus an inline XCA/OpenSSL/Easy-RSA/AD CS guide during Sub-CA CSR activation.

### Changed
- **Comprehensive DE/EN Localization:** Completed English translations across PKI, Public ACME, Vault, Targets, Monitoring, and AD Auto-Enrollment views.

---

## [0.9.0-alpha] – 2026-12-01

### Added
- **External Agents in Firewall Matrix & Diagram (`handlers_firewall.go`, `FirewallMatrixView.tsx`):** Registered agents and site-relays are displayed in the graphical SVG zone diagram and firewall rule table (`Outbound → :8444/TCP HTTPS/mTLS`).
- **Acknowledgeable Firewall Change Notice (`App.tsx`):** Persistent `! Review` badge on the *Firewall Rules & Map* menu item and top-bar notice banner requiring explicit acknowledgment after network-relevant changes.
- **Graphical Agent Explanation (`TargetsAndAgentsView.tsx`):** Visual SVG architecture card explaining *Local Agent (`agent_local`)* vs. *Site-Relay (`site_relay`)* modes.
- **Full Bilingual DE/EN Architecture (`web/src/locales/`, `docs/en/`, `CHANGELOG.en.md`, `GET /api/v1/system/docs?lang=...`):** Scalable dictionary-based translations across all UI views, manuals (numbered 1–6), and changelogs.

### Changed
- **Self-Explanatory Menu Names & Neutral DNS-01 Naming:** Renamed menus for clarity (*Public SSL & DNS-01*, *Internal CA & Certs*, *Cert Vault (.pfx) & CRL*, *Server Rollout & Agents*, *Firewall Rules & Map*), replaced personal sample domains with `example.com`, and added XCA / OpenSSL / AD CS offline Root-CA & CNAME delegation guides.

---

## [0.8.3-alpha] – 2026-12-01
### Fixed
- Consistent DE/EN localization across primary WebGUI tabs and views.

## [0.8.2-alpha] – 2026-12-01
### Added & Fixed
- Dynamic sidebar version display, persistent `DE`/`EN` language preference in `localStorage`, and automatic firewall notice banner.

## [0.8.1-alpha] – 2026-12-01
### Fixed
- Persistent Light/Dark mode across browser refreshes, formatted Markdown renderer in Help & Changelog modal, and removal of internal planning docs from the help menu.

## [0.8.0-alpha] – 2026-12-01
### Added
- **Modular Windows CA / AD Auto-Enrollment on isolated 4th listener (`:8445` HTTPS)** with global on/off toggle (`AUTOCERT_WINCA_ENABLED` & `POST /api/v1/system/modules`).
- Native **Microsoft CEP/CES (`MS-XCEP` / `MS-WSTEP`)** SOAP endpoints, **KB5014754 Strong SID Mapping (`1.3.6.1.4.1.311.25.2`)**, and 1-click **`Deploy-AutoCertGPO.ps1`** generator.

## [0.7.0-alpha] – 2026-12-01
### Added
- Graphical Firewall Matrix (`GET /api/v1/network/firewall-rules`) with CSV export, embedded Help & Changelog modal, and grouped sidebar navigation.

## [0.6.0-alpha] – 2026-12-01
### Added
- Persistent TLS endpoint monitoring, incident history, alert channels (Microsoft Teams Adaptive Cards, PSA Webhook, SMTP), and AD LDAPS / Entra ID OIDC UI.

## [0.5.0-alpha] – 2026-12-01
### Added
- Guided 14-connector target wizard (FortiGate, FortiMail, FortiPAM, Citrix NetScaler, NGINX/Apache, Windows DC/Exchange/NPS/RDS/IIS, Linux) and 1-click agent onboarding with `.exe` / Linux binary downloads.

## [0.4.0-alpha] – 2026-12-01
### Added
- PKCS#12 (`.pfx`) audited export/import, external Sub-CA CSR activation, 5 CRL publishers UI, documentation, and CycloneDX 1.5 SBOM.

## [0.3.0-alpha] – 2026-12-01
### Added
- Native DNS-01 drivers (Infomaniak, Exoscale, Cloudflare, Azure, Hetzner, IONOS, netcup, RFC 2136 TSIG), guided CNAME delegation templates, and public ACME accounts.

## [0.2.0-alpha] – 2026-12-01
### Added
- React 19 + Tailwind CSS v4 embedded WebGUI, persistence with toggleable AES-256-GCM field encryption (`v=1` / `v=0`), password change, and offline TOTP MFA QR setup.

## [0.1.0-alpha] – 2026-12-01
### Added
- Initial multi-tenant core architecture, 3-port listener isolation, Argon2id + Envelope Vault, SHA-256 hash-chained audit log, and hardened Docker stack.
