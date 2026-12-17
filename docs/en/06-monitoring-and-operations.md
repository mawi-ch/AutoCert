# 06 – Monitoring (PRTG / Checkmk / Prometheus), PSA Tickets & Operations

> **Monitoring & sign-in:** Persistent live endpoints, ad-hoc checks ("Check once"), incident history and alert channels (Teams adaptive cards, PSA webhook, SMTP/M365) live under **"Monitoring"**, while AD LDAPS and Entra ID OIDC configuration are managed under **"Users & Sign-in"**.

## 1. Active Live TLS & STARTTLS Validation

AutoCert does not rely on an API upload having reported `HTTP 200`, but actively probes the real network port of the target system:
- **HTTPS / SSL-VPN / web interfaces** (`443`, `8443`, `10443`)
- **Active Directory LDAPS** (`636`)
- **Mail servers SMTP + STARTTLS & SMTPS** (`25`, `587`, `465`)
- **IMAPS & IMAP + STARTTLS** (`993`, `143`)
- **Microsoft RDP / terminal server TLS** (`3389`)

AutoCert compares the **live-delivered SHA-256 thumbprint** with the expected target certificate. If, for example, a web server skipped its reload or a firewall still delivers the old certificate, the status is set to `critical` immediately.

Ad-hoc probes of arbitrary hosts require the permission `monitoring:probe` (not available to auditors) and refuse link-local, multicast and unspecified targets (such as the cloud metadata address `169.254.169.254`).

---

## 2. Integration into PRTG, Checkmk, Zabbix & Prometheus

### Paessler PRTG (`REST Custom v2` sensor)
Set up a sensor in PRTG pointing to `https://<autocert>:8443/api/v1/monitoring/summary` with a bearer token (and optionally the header `X-Tenant-ID` for tenant-specific sensors). The field `$.prtg.result` delivers ready-made channels including thresholds:
- `Valid certificates`
- `Expiry warning (<=21d)`
- `Expiry critical (<=7d)`
- `Shortest remaining lifetime (days)` (warning `< 14`, error `< 7`)
- `Open incidents`
- `Unhealthy live endpoints`

Up to version 0.9.7 the channel names were German: remap existing PRTG sensors after the update.

### Prometheus / Grafana
Endpoint: `GET /api/v1/metrics`
Exports, among others, `autocert_certificates_total{state=...}`, `autocert_min_days_remaining`, `autocert_open_incidents` and `autocert_unhealthy_endpoints`.

---

## 3. State-Based PSA / Ticket Integration & SIEM/Syslog

- **No ticket floods:** Every error creates exactly **one** open incident based on a deterministic `dedup_key` (`incident.created` webhook with HMAC-SHA256 signature `X-AutoCert-Signature`). As soon as renewal or rollout has succeeded, AutoCert automatically sends `incident.resolved` with the same `correlation_id`, so your PSA/ticket system can close the ticket automatically.
- **SIEM / FortiAnalyzer:** Set `AUTOCERT_SYSLOG_ADDR=10.0.0.20:514` and `AUTOCERT_SYSLOG_FORMAT=cef` to forward all events in Common Event Format in real time.

---

## 4. Verifying the Audit Hash Chain (Compliance / Audit)

Every audit log entry contains the SHA-256 hash of its predecessor (`prev_hash`). To prove at any time that nothing was tampered with:

```bash
autocert-cli --url https://autocert.intern.lan:8443 --token "$TOKEN" audit-verify
```

**Archiving:** The chain grows with every entry and is loaded completely at startup. Under *System → Audit* a GlobalSuperAdmin exports all entries before a date as a JSON file (`GET /api/v1/audit/archive?before=YYYY-MM-DD`) and then removes them from the database (`POST /api/v1/audit/archive` with `up_to_seq`, the `entry_hash` of the last exported entry and their own password). The hash proves that the export exists; the newest entry always stays. A checkpoint signed with the audit HMAC key (`audit_checkpoint` in the state) marks the last archived entry: if entries at the start are deleted afterwards or the checkpoint is missing, verification fails. Each archive file contains the checkpoint of the previous file and can be verified on its own with it; consecutive files together form the complete chain. The archiving itself is logged as `audit.archived`. Verify offline (oldest archive first; MACs included with `AUTOCERT_MASTER_KEY_FILE`):

```bash
autocert-cli audit-archive-verify autocert-audit-1-500.json autocert-audit-501-900.json
```

---

## 5. Certificate Details, PQC Assessment & Central Operational Log

- **Today – what needs you:** The start page lists only what needs a person: failed renewals and rollouts, expired certificates, certificates without automatic renewal from 21 days before expiry (also short-lived ones), offline agents, unhealthy endpoints and open incidents – each with cause, action and a button to the right place. Certificates AutoCert renews on its own do not show up there. Known connection failures (name not resolvable, connection refused, no answer, sign-in rejected, certificate not trusted) are shown as cause and action; the technical message stays one click away.
- **Lifeline:** In the list, the detail and on "Today" a bar shows the lifetime (issued on the left, expiry on the right), the planned renewal (blue tick) and the assigned systems (green rolled out, amber pending, red failed).
- **Several certificates at once:** In the certificate list, tick several certificates and roll them out again to all assigned systems (`targets:deploy`) or set the same responsible person for all of them (`certs:issue`). The requests run one after another; the message says how many worked.
- **Certificate & CA Inspection:** The detail view (side panel) inspects chain integrity, validity, private key matching, PQC readiness (`X25519MLKEM768` / ECDSA / RSA), DANE TLSA (`3 1 1`), SPKI pin, typed SANs, Basic/Name Constraints, embedded CT SCTs and supports live online OCSP/CRL checks (requires `monitoring:probe`).
- **Central Operational Server Log (*System › Server log*):** Separate from the tamper-evident audit hash chain, AutoCert collects runtime log events (scheduler, ACME, CRL/OCSP, agents, deployment, TLS) in a bounded ring buffer with level/component filtering, search, `.log` download and clear action. Access is restricted to global roles (`GlobalSuperAdmin`, `GlobalAuditor`) to preserve tenant isolation.
