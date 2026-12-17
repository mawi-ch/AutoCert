# AGENTS.md

Guidance for AI coding agents (and humans) working in this repository. Human-oriented docs: [README.md](./README.md) (English) / [README.de.md](./README.de.md), [CONTRIBUTING.md](./CONTRIBUTING.md), [docs/](./docs).

## What this is

**AutoCert** – multi-tenant certificate lifecycle platform (public ACME DNS-01, internal 2-tier PKI, CRL/OCSP, deployment to targets, mTLS agent). Go backend (`cmd/`, `internal/`) with an embedded React 19 + TypeScript + Tailwind v4 web UI (`web/`). Alpha software.

## Verify before you finish

Local Go/Node toolchains may be missing (they are on the maintainer's Windows machine). Docker is always available:

```bash
make docker-check     # gofmt, go vet, staticcheck, go test, tsc, i18n check, web unit tests – Docker only
make check            # same with local Go + Node
make build            # docker image build; runs ALL tests, tsc and the i18n check inside the build
```

- Fast iteration without `make`: `docker run -v <repo>:/repo -w /repo golang:1.26-alpine go test ./...` and `npm run check` (tsc, i18n, `node --test` on `src/**/*.test.ts`) in `web/` (Node 22).
- A change is not done until `make docker-check` (or the equivalent) passes. State clearly if you could not run it.

## Layout

| Path | Purpose |
| :--- | :--- |
| `cmd/autocert-server`, `-cli`, `-agent` | Binaries. Server start in `main.go`, `bootstrap.go`, `backup.go` |
| `internal/api` | HTTP: `routes.go` (listeners/routes), `middleware.go`, `respond.go`, `handlers_<domain>.go`, `sanitize.go`, `agent_api.go`/`agent_auth.go` |
| `internal/store` | In-memory state + persistence (SQLite via the `StateBackend` interface). `repo_<entity>.go`, `models.go` |
| `internal/auth` | Sessions, RBAC (`providers.go`), TOTP, rate limiter, brute-force guard |
| `internal/i18n` | Server-side translated messages and localizable errors |
| `internal/pki`, `acmeserver`, `acmeclient`, `revocation`, `deploy`, `monitor`, `scheduler` | Domain logic |
| `docs/de`, `docs/en` | Bilingual docs (embedded into the binary by `docs/embed.go`) |
| `web/src/features/<domain>` | UI per domain (large views: `tabs/` + `use<X>State` + `<X>Context`); `app/` shared state and routing, `components/layout/` shell, `i18n/` texts, `lib/`, `api/` |

Five listeners: `8443` admin UI/API, `8444` ACME, `8445` optional Windows CA, `8446` agent (mTLS required), `8080` CRL/OCSP (plain HTTP, read-only).

## Guiding principles

They apply to every change, in this order:

1. **Security** – never trade it for convenience; secure defaults, validation at every trust boundary, least privilege.
2. **Maintainability** – the smallest complete change; no dead code, no speculative options; new logic gets a test.
3. **RFC fidelity** – follow the MUST/SHOULD of the relevant RFC (ACME RFC 8555/9773, X.509 RFC 5280, OCSP RFC 6960 …);
   protocol code cites the RFC and section in a comment; a deliberate deviation is marked `shortcut: <limit>, <when to fix>`.

## Hard rules

### Internationalization – no hard-coded user-facing text
- **Web UI:** `const { t } = useI18n(); t("namespace.key", { param })`. Add the key to **both** `web/src/i18n/locales/de/<ns>.ts` and `…/en/<ns>.ts` (same placeholders `{name}`). `npm run check:i18n` fails on missing keys, mismatched placeholders, unused keys and raw text in JSX/attributes/toasts. Purely technical strings go into `web/scripts/i18n-allow.json`.
- **Backend:** user-visible errors are `i18n.New("msg.<area>.<name>", args…)` (lower layers) or `p.fail(w, r, status, "msg.api.<name>", args…)` / `p.failErr(w, r, status, err)` (handlers). Add the text to **both** `internal/i18n/messages_de.go` and `messages_en.go` with identical format verbs; tests enforce parity and that every referenced key exists. Never use `writeError` (removed) or `http.Error` with German text for API responses.
- Server texts that end up in the UI (incidents, deploy results, firewall matrix, diagnostics) are stored or built as message keys and translated at the API boundary with the caller's language (`i18n.FromRequest(r)`, `store.I18nText`, `DeployResult.Text(lang)`) – never as finished German strings.
- Logs, audit entries, technical error details, CLI output, generated scripts and machine-facing texts (ACME problem details, PRTG channels, Prometheus HELP) are **English** and not translated.
- **No fixed languages in code:** never branch on `"de"`/`"en"` outside the i18n infrastructure. Use `SUPPORTED_LANGS`/`nextLang`/`currentLang()` (web), `i18n.Supported()`/`i18n.Default` (Go), `docs.Supported`; format dates with the UI language. Adding a language is described in CONTRIBUTING.md ("Adding a language").
- **Docs:** every file in `docs/de/` needs the same file name in `docs/en/` (English, language-neutral names). A test enforces it. Update the changelog in both languages under `[Unreleased]`.

### Security invariants
- API responses must **never** contain sealed secrets (`private_key_sealed`, `credentials_sealed`, `wrapped_dek`…). Wrap store structs with the `scrub*` helpers in `internal/api/sanitize.go` before `writeJSON`.
- RBAC lives in `internal/auth/providers.go` (`HasPermission`). The UI mirror is `web/src/lib/permissions.ts` (display only). New permission ⇒ update both and extend `internal/api/rbac_test.go`. Private-key export needs `certs:export_key`; active probing needs `monitoring:probe`.
- Sessions are short-lived tokens checked against the user's `TokenVersion`; security-relevant user changes bump it inside `Repository.SaveUser`. Don't bypass `SaveUser` for such changes.
- Local accounts: password policy (`acrypto.ValidatePassword`), `MustChangePassword`, optional enforced admin MFA. Sessions of such accounts carry a `Restriction` (`password_change`/`mfa_setup`) enforced in `withAuth`/`withSession` via `auth.RestrictedPathAllowed` – new self-service auth endpoints that must work while restricted have to be added there. TOTP steps are single-use (`TOTPLastStep`), recovery codes are stored as hashes only.
- Audit entries carry an HMAC (`audit.VerifyChainKeyed`); backups always use `EnvelopeVault.SealBackup` (never the field-encryption toggle). Input that reaches `ssh`/`scp`/remote shells must pass `internal/sshutil`; agent reload commands go through the allowlist in `internal/agent/reload.go`.
- The agent listener requires an mTLS client cert bound to the agent ID (`withAgentMTLS`); agent job payloads are sealed at rest and scrubbed after ack.
- Public CRL/OCSP endpoints are unauthenticated: keep them cached and rate-limited (`Service.GenerateCRL` caches; call `RefreshCRL` after revocations).
- Destructive UI actions use `useConfirm()`; hide unavailable controls with `useCan()`.

### Code conventions
- Go 1.26, `gofmt`, `staticcheck` (config in `staticcheck.conf`). **Code comments are English** (Go, TypeScript, scripts, config) – also when editing older code. Log and audit messages are English as well.
- Add `//go:build`-aware code carefully: server and agent also build for Windows (`GOOS=windows go build ./cmd/...`).
- Tenant isolation: every repository accessor takes an `AccessScope`; use `AssertScope`/`matchesTenantFilter`, never read `r.state` across tenants.
- Frontend: strict TypeScript with `noUnusedLocals`; shared state via `useApp()`, not prop drilling; one feature per folder, PascalCase component files.

## Repository facts and pitfalls

- **Line endings are LF** (`.gitattributes`). Some editors on Windows write CRLF; avoid whole-file rewrites that change endings.
- `internal/ui/dist` is build output (git-ignored except `.gitkeep`). Without a built UI the server answers with a hint; the Docker build produces it. `go:embed all:dist` must keep working with only `.gitkeep`.
- State is persisted as one JSON document per mutation (`Repository.persistLocked`) – avoid adding hot-path writes (e.g. per-request) without batching.
- `go.mod`/`go.sum` and `web/package-lock.json` are committed; use `npm ci`, not `npm install`, in builds.
- Generated/one-off refactoring tools are **not** kept in the repo; don't add scratch scripts.
- Conventional commits (`feat:`, `fix:`, `refactor:`, `docs:` …), small and topical. Don't commit `.env`, `secrets/`, keys or certificates.

## Extension modules

- Vendor HTTPS integrations (firewalls, load balancers, hypervisors, cloud DNS …) are **not** Go code: they are declarative modules (`internal/modules`, docs chapter 08) maintained in the separate repo `mawi-ch/AutoCert-Modules`, signed in its CI with the `MODULE_SIGNING_KEY` secret. Never commit a signing private key. Built in stay only SSH, WinRM, the agent, webhooks, RFC 2136 and Windows DNS via the agent.
- The pre-trusted public key and the default catalog URL are constants in `internal/modules/catalog.go`. `internal/modules/seed/` holds the signed ZIPs plus `catalog.json` of a release (bundled offline fallback); to update it, copy the release assets there unchanged – `module_catalog_test.go` checks every bundled module against the official key.
- Mapping of removed built-in types to modules (and credential field renames) lives in `internal/api/module_catalog.go` (`SetupOfficialModules`, run at server start). Module field names must keep the old names so sealed credentials stay valid.
- Tooling: `autocert-cli module-test` (render steps against sample data), `module-pack`, `module-catalog`.

## Operating the test instance

The maintainer runs a local test stack (`docker compose -f deploy/docker/docker-compose.yml --env-file .env up -d --build`): admin UI on `https://localhost:8443` (self-signed certificate – use `-k`). Rebuild and recreate only the server container with `up -d --no-deps autocert-server`; the instance uses SQLite, its data lives in the Docker volume `autocert_autocert_data` (compose project `autocert` + volume `autocert_data`; a bare `docker run -v autocert_data:…` silently creates a new, empty volume) – do not delete volumes without being asked. For destructive or load tests spin up a throw-away container with its own SQLite volume and different ports instead of using the maintainer's instance.

## UI checks

Design decisions (direction, tokens, components, patterns) are in [.interface-design/system.md](./.interface-design/system.md): use the tokens and shared components from there instead of raw Tailwind colours. `web/`: after UI changes also verify in a browser (Playwright image `mcr.microsoft.com/playwright`): no horizontal overflow at 390/768/1024/1440 px, no console errors, keyboard focus visible, both languages. Layout rules: new pages must work below 1024 px (sidebar is an off-canvas menu), put long `<option>`/text in containers that can shrink (`min-w-0`, `break-words`), keep interactive controls reachable by keyboard, and give icon-only buttons an `aria-label`.
