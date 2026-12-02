# 06 – Monitoring (PRTG / Checkmk / Prometheus), PSA Tickets & Operations

> **As of `0.6.0-alpha`:** Permanent live endpoints, incident history, alert channels (Teams adaptive cards, PSA webhook, SMTP) as well as the AD LDAPS and Entra ID OIDC configuration are available directly in the **"Monitoring, Alerts & SSO"** tab of the web UI.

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
- `Gueltige Zertifikate` (valid certificates)
- `Warnung Ablauf (<=21d)` (expiry warning)
- `Kritisch Ablauf (<=7d)` (expiry critical)
- `Kuerzeste Restlaufzeit (Tage)` (shortest remaining lifetime; warning `< 14`, error `< 7`)
- `Offene Incidents` (open incidents)
- `Fehlerhafte Live-Endpunkte` (failing live endpoints)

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
