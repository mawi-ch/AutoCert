# TODO

Open items from the repo audit of 2026-12-11 and the comparison with certmagic, win-acme, acme.sh, xipki and CertWarden
(2026-12-17). Guiding principles: security, maintainability, RFC fidelity (see AGENTS.md).

## Nice to have

- **Audit table cannot shrink:** `autocert_audit` grows by one row per entry forever, and the full chain is still loaded into
  memory at startup. Fine for years at normal load; if it ever matters, add archiving (export + signed checkpoint) rather than deleting rows.
- **Certificate timeline gaps:** steps of failed *new* public orders and DNS tests stay in memory only (`internal/api/acme_jobs.go`); timeline rows are not part of backups and are not deleted with their tenant.
- **Unused status `expiring_soon`:** accepted as live in `scheduler.LiveStatus` but never set; set it or remove it together with the UI filter.

## Next (RFC fidelity and interoperability)

- **tls-alpn-01 (RFC 8737) in the internal ACME server:** the FortiGate ACME client prefers it; today only http-01 and dns-01.
- **Agent status:** mTLS certificate expiry, open and failed jobs per agent, outdated-version hint, last contact in local time.

## Later, only on demand

dns-persist-01 (draft; once Let's Encrypt offers it in production), EST server (RFC 7030) for network devices,
CT log monitoring of own domains, PKCS#11/HSM for CA keys, IIS site discovery via the agent, IIS Centralized Certificate Store.

Deliberately not planned: HTTP-01/TLS-ALPN-01 in the public client (needs inbound ports), on-demand TLS (a web server
feature), DNS APIs as Go code (extension modules instead), SCEP (shared-secret legacy protocol).

## Not audited yet

`web/`, `cmd/autocert-agent`, `internal/acmeclient`, `internal/pki/ca_manager.go` (in detail), module manifest/template
rendering, monitoring/probes, `internal/dnscheck`, CRL publishers, backup/restore, encryption-mode migration.
`go test -race ./...` passes (2026-12-17).
