# AutoCert – developer commands. `make help` lists all targets.
# Without a local Go/Node toolchain: targets with the prefix docker- (only Docker required).

GO_IMAGE   ?= golang:1.26-alpine
NODE_IMAGE ?= node:22-alpine
STATICCHECK_VERSION ?= v0.6.1
COMPOSE    ?= docker compose -f deploy/docker/docker-compose.yml --env-file .env
SYFT_IMAGE ?= anchore/syft:v1.57.2
# Optional Authenticode signature of the Windows binaries (make dist-windows SIGN_PFX=... SIGN_PASS_FILE=...).
SIGN_PFX           ?=
SIGN_PASS_FILE     ?=
SIGN_TIMESTAMP_URL ?=
VERSION    := $(shell sed -n 's/.*Version = "\(.*\)"/\1/p' internal/version/version.go)
# Same exclusions in .github/workflows/release.yml: only sources (go.mod, package-lock.json) count, no build artifacts.
SBOM_ARGS  := --exclude './dist/**' --exclude './.github/**' --exclude './web/node_modules/**' --exclude './internal/ui/dist/**' \
              --source-name AutoCert -o cyclonedx-json -q

.DEFAULT_GOAL := help
.PHONY: sbom dist-windows help check fmt vet vuln lint test web-install web-check web-build build up docker-check docker-go docker-web e2e

help: ## Alle Ziele anzeigen
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

check: fmt vet lint vuln test web-check ## Alle Prüfungen (Go + Web + i18n)

fmt: ## gofmt-Prüfung (Fehler bei unformatierten Dateien)
	@test -z "$$(gofmt -l cmd internal docs)" || (echo "gofmt nötig für:"; gofmt -l cmd internal docs; exit 1)

vet: ## go vet
	go vet ./...

vuln: ## Bekannte Schwachstellen (govulncheck)
	@command -v govulncheck >/dev/null || go install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck ./...

lint: ## staticcheck
	@command -v staticcheck >/dev/null || go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	staticcheck ./...

test: ## Go-Tests
	go test ./...

web-install: ## Web-Abhängigkeiten installieren (npm ci)
	cd web && npm ci

web-check: ## TypeScript-Prüfung + i18n-Prüfung
	cd web && npm run check

web-build: ## Web-UI bauen (schreibt nach internal/ui/dist)
	cd web && npm run build

build: ## Docker-Image bauen (führt alle Tests im Build aus)
	$(COMPOSE) build autocert-server

up: ## Stack starten (Server mit eingebettetem SQLite)
	$(COMPOSE) up -d --build

docker-go: ## Go-Prüfungen im Container (gofmt, vet, staticcheck, Tests)
	docker run --rm -v "$(CURDIR):/repo" -w /repo $(GO_IMAGE) sh -c \
	  'apk add --no-cache git >/dev/null && test -z "$$(gofmt -l cmd internal docs)" && go vet ./... && go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) && /go/bin/staticcheck ./... && go test ./...'

docker-web: ## Web-Prüfungen im Container (tsc + i18n)
	docker run --rm -v "$(CURDIR)/web:/web" -w /web $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run check'

docker-check: docker-go docker-web ## Alle Prüfungen nur mit Docker

sbom: ## SBOM.cdx.json (CycloneDX) aus go.mod und web/package-lock.json neu erzeugen – nur Docker nötig
	docker run --rm -v "$(CURDIR):/src:ro" $(SYFT_IMAGE) scan dir:/src $(SBOM_ARGS) --source-version $(VERSION) > SBOM.cdx.json

dist-windows: ## Windows-Binaries (Server, CLI, Agent) nach dist/ bauen – Docker + make (Linux, macOS, WSL)
	docker run --rm -v "$(CURDIR):/repo" -v /repo/web/node_modules -w /repo/web $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run build'
	docker run --rm -v "$(CURDIR):/repo" -w /repo -e CGO_ENABLED=0 -e GOOS=windows -e GOARCH=amd64 $(GO_IMAGE) sh -c \
	  'mkdir -p dist && for c in server cli agent; do go build -trimpath -ldflags="-s -w" -o dist/autocert-$$c.exe ./cmd/autocert-$$c || exit 1; done'
	@if [ -n "$(SIGN_PFX)" ]; then \
	  docker run --rm -v "$(CURDIR):/repo" -v "$(abspath $(SIGN_PFX)):/sign/cert.pfx:ro" -v "$(abspath $(SIGN_PASS_FILE)):/sign/pass:ro" \
	    -e SIGN_TIMESTAMP_URL="$(SIGN_TIMESTAMP_URL)" -w /repo debian:bookworm-slim \
	    sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq osslsigncode >/dev/null && sh deploy/sign-windows.sh /sign/cert.pfx /sign/pass dist/*.exe'; \
	else echo "Hinweis: unsigniert (SIGN_PFX nicht gesetzt)"; fi
	docker run --rm -v "$(CURDIR):/repo" -w /repo/dist $(GO_IMAGE) sh -c 'sha256sum *.exe > SHA256SUMS.txt'
	@rm -f web/tsconfig.tsbuildinfo; rmdir web/node_modules 2>/dev/null || true
	@echo "Fertig: dist/autocert-server.exe, autocert-cli.exe, autocert-agent.exe (+ SHA256SUMS.txt)"

e2e: ## End-to-End-Suite (Docker): lego, Pebble und BIND gegen ein frisch gebautes Image
	sh deploy/e2e/run.sh
