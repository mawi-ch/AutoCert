# Mitwirken / Contributing

[Deutsch](#deutsch) · [English](#english)

---

## Deutsch

### Voraussetzungen
Go 1.26 und Node 22 – oder nur Docker (`make docker-check`).

### Vor jedem Commit
```bash
make check           # gofmt, go vet, staticcheck, Go-Tests, tsc, i18n-Prüfung
# ohne lokale Toolchain:
make docker-check
```
Der Docker-Build (`make build`) führt dieselben Prüfungen aus und scheitert bei Verstössen.

`make e2e` (nur Docker) testet die Abläufe von aussen: Es baut ein Image und startet AutoCert mit lego, Pebble (Test-CA von Let's Encrypt) und BIND in einem eigenen Compose-Projekt ohne Host-Ports (`deploy/e2e/`). Geprüft werden interner ACME mit und ohne EAB, CDP/OCSP/AIA, Sperrung (CRL und OCSP), die öffentliche Bestellung per DNS-01 (RFC 2136) und der Public-Proxy. Danach wird alles mit `down -v` entfernt.

### Projektstruktur
| Pfad | Inhalt |
| :--- | :--- |
| `cmd/` | Binaries: `autocert-server`, `autocert-cli`, `autocert-agent` |
| `internal/api/` | HTTP-Handler je Listener und Fachgebiet (`handlers_*.go`), Middleware, Routen (`routes.go`) |
| `internal/store/` | Zustand & Persistenz je Entität (`repo_*.go`), Modelle, SQLite |
| `internal/i18n/` | Serverseitig übersetzte Meldungen (Deutsch/Englisch) |
| `docs/de`, `docs/en` | Dokumentation, identische Dateinamen je Sprache |
| `web/src/features/` | Oberfläche je Fachgebiet; `app/` gemeinsamer Zustand, `i18n/` Texte, `components/` wiederverwendbare Bausteine |

### Internationalisierung (i18n)
Alle sichtbaren Texte sind zweisprachig (Deutsch = Referenz, Englisch). **Keine** Texte im Code hartkodieren.

**Web-UI**
- Texte liegen in `web/src/i18n/locales/<sprache>/<namespace>.ts` (ein Namespace je Fachgebiet, `common` für Gemeinsames).
- Verwendung: `const { t } = useI18n();` → `t("vault.revokeCertificate")`, mit Platzhaltern `t("targets.firewallHintAgent", { name })` und `{name}` im Text.
- Neuer Text: Schlüssel in **beiden** Sprachdateien ergänzen. Der Compiler verhindert unbekannte oder fehlende Schlüssel (`en` ist gegen `de` typisiert).
- `npm run check:i18n` prüft Katalogparität, Platzhalter, ungenutzte Schlüssel und hartkodierte Texte (JSX-Text, `placeholder`/`title`/`aria-label`/`alt`, Toasts). Rein technische Texte (z. B. `HTTPS`, Hostnamen) stehen in `web/scripts/i18n-allow.json`.
- Die gewählte Sprache wird als `Accept-Language` an die API gesendet.

**Backend**
- Nutzersichtbare Fehler sind lokalisierbar: `i18n.New("msg.store.user_not_found")` (Fehler aus Store/PKI/Auth) bzw. `p.fail(w, r, status, "msg.api.…", args…)` im Handler. Texte stehen in `internal/i18n/messages_de.go` und `messages_en.go` (gleiche Schlüssel, gleiche Platzhalter – ein Test prüft das).
- API-Antworten enthalten `{"error": "<übersetzt>", "code": "msg.…"}`; der Code ist sprachunabhängig stabil.
- Logs, Audit-Einträge, technische Fehlerdetails, CLI-Ausgaben, erzeugte Skripte und Texte für Maschinen (ACME-Fehler, PRTG, Prometheus) sind **englisch** und werden nicht übersetzt.

**Dokumentation**
- Jede Datei in `docs/de/` braucht dieselbe Datei in `docs/en/` (Test `docs/embed_test.go`). Dateinamen sind englisch und sprachneutral.

**Weitere Sprache ergänzen**
1. Web-UI: Ordner `web/src/i18n/locales/<code>/` als Kopie von `de/` anlegen und übersetzen; in `web/src/i18n/types.ts` den Code in `SUPPORTED_LANGS` und `LOCALE_LABELS` eintragen und den Katalog in `web/src/i18n/translate.ts` registrieren. Der Sprachumschalter wechselt reihum durch alle Sprachen; Datumsangaben folgen der gewählten Sprache.
2. Backend: `internal/i18n/messages_<code>.go` mit denselben Schlüsseln und Formatverben anlegen und in `catalogs` (`internal/i18n/i18n.go`) eintragen. Optional einen Katalog für die Zielsystem- und DNS-Vorlagen in `templateCatalogs` (`internal/api/catalog_en.go`).
3. Handbuch: Ordner `docs/<code>/` mit denselben Dateinamen anlegen und im `//go:embed`-Muster in `docs/embed.go` ergänzen.
Fehlende Texte fallen auf Deutsch zurück; die Tests prüfen Schlüssel und Platzhalter für alle Sprachen.

**Kommentare im Code** sind Englisch (Go, TypeScript, Skripte). Log- und Audit-Meldungen bleiben unverändert.

### Sicherheit
- API-Antworten dürfen keine versiegelten Geheimnisse enthalten (`internal/api/sanitize.go`).
- Neue Berechtigungen in `internal/auth/providers.go` **und** `web/src/lib/permissions.ts` pflegen; Tests in `internal/api/rbac_test.go` ergänzen.

---

## English

### Prerequisites
Go 1.26 and Node 22 – or just Docker (`make docker-check`).

### Before every commit
```bash
make check           # gofmt, go vet, staticcheck, Go tests, tsc, i18n check
# without a local toolchain:
make docker-check
```
The Docker build (`make build`) runs the same checks and fails on violations.

`make e2e` (Docker only) tests the flows from the outside: it builds an image and starts AutoCert with lego, Pebble (Let's Encrypt's test CA) and BIND in a separate Compose project without host ports (`deploy/e2e/`). It checks the internal ACME with and without EAB, CDP/OCSP/AIA, revocation (CRL and OCSP), the public order via DNS-01 (RFC 2136) and the public proxy. Afterwards everything is removed with `down -v`.

### Project layout
| Path | Content |
| :--- | :--- |
| `cmd/` | Binaries: `autocert-server`, `autocert-cli`, `autocert-agent` |
| `internal/api/` | HTTP handlers per listener and domain (`handlers_*.go`), middleware, routes (`routes.go`) |
| `internal/store/` | State & persistence per entity (`repo_*.go`), models, SQLite |
| `internal/i18n/` | Server-side translated messages (German/English) |
| `docs/de`, `docs/en` | Documentation, identical file names per language |
| `web/src/features/` | UI per domain; `app/` shared state, `i18n/` texts, `components/` reusable pieces |

### Internationalization (i18n)
All visible text is bilingual (German = reference, English). **Never** hard-code user-facing text.

**Web UI**
- Texts live in `web/src/i18n/locales/<language>/<namespace>.ts` (one namespace per domain, `common` for shared ones).
- Usage: `const { t } = useI18n();` → `t("vault.revokeCertificate")`, with placeholders `t("targets.firewallHintAgent", { name })` and `{name}` in the text.
- New text: add the key to **both** language files. The compiler rejects unknown or missing keys (`en` is typed against `de`).
- `npm run check:i18n` verifies catalog parity, placeholders, unused keys and hard-coded text (JSX text, `placeholder`/`title`/`aria-label`/`alt`, toasts). Purely technical text (e.g. `HTTPS`, host names) is listed in `web/scripts/i18n-allow.json`.
- The selected language is sent to the API as `Accept-Language`.

**Backend**
- User-visible errors are localizable: `i18n.New("msg.store.user_not_found")` (store/PKI/auth errors) or `p.fail(w, r, status, "msg.api.…", args…)` in handlers. Texts live in `internal/i18n/messages_de.go` and `messages_en.go` (same keys, same placeholders – a test enforces this).
- API responses contain `{"error": "<translated>", "code": "msg.…"}`; the code is stable across languages.
- Logs, audit entries, technical error details, CLI output, generated scripts and machine-facing texts (ACME errors, PRTG, Prometheus) are **English** and not translated.

**Documentation**
- Every file in `docs/de/` needs the same file in `docs/en/` (test `docs/embed_test.go`). File names are English and language-neutral.

**Adding a language**
1. Web UI: create `web/src/i18n/locales/<code>/` as a copy of `de/` and translate it; add the code to `SUPPORTED_LANGS` and `LOCALE_LABELS` in `web/src/i18n/types.ts` and register the catalog in `web/src/i18n/translate.ts`. The language toggle cycles through all languages; dates follow the selected language.
2. Backend: create `internal/i18n/messages_<code>.go` with the same keys and format verbs and add it to `catalogs` (`internal/i18n/i18n.go`). Optionally add a catalog for the target and DNS templates to `templateCatalogs` (`internal/api/catalog_en.go`).
3. Manual: create `docs/<code>/` with the same file names and add it to the `//go:embed` pattern in `docs/embed.go`.
Missing texts fall back to German; the tests check keys and placeholders for every language.

**Code comments** are written in English (Go, TypeScript, scripts). Log and audit messages stay unchanged.

### Security
- API responses must never contain sealed secrets (`internal/api/sanitize.go`).
- Maintain new permissions in `internal/auth/providers.go` **and** `web/src/lib/permissions.ts`; extend the tests in `internal/api/rbac_test.go`.
