# TODO

Open findings from the repo audit of 2026-12-11. All "must fix" and "should fix" items are done (see the changelog under `[Unreleased]`).

## Nice to have

- **staticcheck fails** on `internal/applog/applog_test.go:53` (S1039, unnecessary `fmt.Sprintf`), so `make docker-check` stops before `go test`.
- **Dead wrappers:** `auth.SecurityHeadersMiddleware` (no callers), `auth.RateLimitMiddleware` and
  `acmeserver.Server.CreateEABProvisionerToken` (tests only). Delete and call the full variants.
- **`BruteforceGuard.IsBlocked` duplicates `RetryAfter`:** replace the body with `return g.RetryAfter(ip, u) > 0`.
- **Audit throttle per full IPv6 address:** `auditUnauthAllowed` and the brute-force guard key on the full address; a client
  with a /64 can rotate addresses. The rate limiter already masks IPv6 to /64 (`auth.clientKey`); reuse that for these keys.
- **Audit table cannot shrink:** `autocert_audit` grows by one row per entry forever, and the full chain is still loaded into
  memory at startup. Fine for years at normal load; if it ever matters, add archiving (export + signed checkpoint) rather than deleting rows.

## Not audited yet

`web/`, `cmd/autocert-agent`, `internal/acmeclient`, `internal/pki/ca_manager.go` (in detail), module manifest/template
rendering, monitoring/probes, `internal/dnscheck`, CRL publishers, backup/restore, encryption-mode migration.
No race detector run (`go test -race ./...`).
