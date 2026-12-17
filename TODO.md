# TODO

Open items from the repo audit of 2026-12-11 and the comparison with certmagic, win-acme, acme.sh, xipki and CertWarden
(2026-12-17). Guiding principles: security, maintainability, RFC fidelity (see AGENTS.md).

## Nice to have

- **Audit table cannot shrink:** `autocert_audit` grows by one row per entry forever, and the full chain is still loaded into
  memory at startup. Fine for years at normal load; if it ever matters, add archiving (export + signed checkpoint) rather than deleting rows.
- **Certificate timeline gaps:** steps of failed *new* public orders and DNS tests stay in memory only (`internal/api/acme_jobs.go`); timeline rows are not part of backups and are not deleted with their tenant.
- **Unused status `expiring_soon`:** accepted as live in `scheduler.LiveStatus` but never set; set it or remove it together with the UI filter.

## Next (RFC fidelity and interoperability)

- **ARI in the internal ACME server** (RFC 9773: `renewalInfo` in the directory, `replaces` in newOrder). Lets Caddy/certmagic,
  win-acme, certbot and acme.sh renew in time on their own, and lets AutoCert trigger a mass renewal after a sub-CA revocation.
- **Alternate chains** (RFC 8555 §7.4.2, `Link: rel="alternate"`): `preferred_chain` per ACME account.
- **Docs: other ACME clients against AutoCert** (chapter 04, de+en): win-acme (`--baseuri` + EAB), Caddy/certmagic
  (`acme_ca`, `acme_eab`), acme.sh (`--server`), certbot – for the internal CA and the public ACME proxy.
- **Issuer fallback** (as in certmagic): optional second ACME account per certificate, used after repeated failures.

## Later, only on demand

dns-persist-01 (draft; once Let's Encrypt offers it in production), EST server (RFC 7030) for network devices,
CT log monitoring of own domains, PKCS#11/HSM for CA keys, IIS site discovery via the agent, IIS Centralized Certificate Store.

Deliberately not planned: HTTP-01/TLS-ALPN-01 in the public client (needs inbound ports), on-demand TLS (a web server
feature), DNS APIs as Go code (extension modules instead), SCEP (shared-secret legacy protocol).

## Not audited yet

`web/`, `cmd/autocert-agent`, `internal/acmeclient`, `internal/pki/ca_manager.go` (in detail), module manifest/template
rendering, monitoring/probes, `internal/dnscheck`, CRL publishers, backup/restore, encryption-mode migration.
`go test -race ./...` passes (2026-12-17).
