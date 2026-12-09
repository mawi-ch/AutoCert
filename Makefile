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

help: ## Show all targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

check: fmt vet lint vuln test web-check ## All checks (Go + web + i18n)

fmt: ## gofmt check (fails on unformatted files)
	@test -z "$$(gofmt -l cmd internal docs)" || (echo "gofmt needed for:"; gofmt -l cmd internal docs; exit 1)

vet: ## go vet
	go vet ./...

vuln: ## Known vulnerabilities (govulncheck)
	@command -v govulncheck >/dev/null || go install golang.org/x/vuln/cmd/govulncheck@latest
	govulncheck ./...

lint: ## staticcheck
	@command -v staticcheck >/dev/null || go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	staticcheck ./...

test: ## Go tests
	go test ./...

web-install: ## Install web dependencies (npm ci)
	cd web && npm ci

web-check: ## TypeScript check + i18n check
	cd web && npm run check

web-build: ## Build the web UI (writes to internal/ui/dist)
	cd web && npm run build

build: ## Build the Docker image (runs all tests in the build)
	$(COMPOSE) build autocert-server

up: ## Start the stack (server with embedded SQLite)
	$(COMPOSE) up -d --build

docker-go: ## Go checks in a container (gofmt, vet, staticcheck, tests)
	docker run --rm -v "$(CURDIR):/repo" -w /repo $(GO_IMAGE) sh -c \
	  'apk add --no-cache git >/dev/null && test -z "$$(gofmt -l cmd internal docs)" && go vet ./... && go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) && /go/bin/staticcheck ./... && go test ./...'

docker-web: ## Web checks in a container (tsc + i18n)
	docker run --rm -v "$(CURDIR)/web:/web" -w /web $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run check'

docker-check: docker-go docker-web ## All checks with Docker only

sbom: ## Regenerate SBOM.cdx.json (CycloneDX) from go.mod and web/package-lock.json – Docker only
	docker run --rm -v "$(CURDIR):/src:ro" $(SYFT_IMAGE) scan dir:/src $(SBOM_ARGS) --source-version $(VERSION) > SBOM.cdx.json

dist-windows: ## Build Windows binaries (server, CLI, agent) into dist/ – Docker + make (Linux, macOS, WSL)
	docker run --rm -v "$(CURDIR):/repo" -v /repo/web/node_modules -w /repo/web $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run build'
	docker run --rm -v "$(CURDIR):/repo" -w /repo -e CGO_ENABLED=0 -e GOOS=windows -e GOARCH=amd64 $(GO_IMAGE) sh -c \
	  'mkdir -p dist && for c in server cli agent; do go build -trimpath -ldflags="-s -w" -o dist/autocert-$$c.exe ./cmd/autocert-$$c || exit 1; done'
	@if [ -n "$(SIGN_PFX)" ]; then \
	  docker run --rm -v "$(CURDIR):/repo" -v "$(abspath $(SIGN_PFX)):/sign/cert.pfx:ro" -v "$(abspath $(SIGN_PASS_FILE)):/sign/pass:ro" \
	    -e SIGN_TIMESTAMP_URL="$(SIGN_TIMESTAMP_URL)" -w /repo debian:bookworm-slim \
	    sh -c 'apt-get update -qq >/dev/null && apt-get install -y -qq osslsigncode >/dev/null && sh deploy/sign-windows.sh /sign/cert.pfx /sign/pass dist/*.exe'; \
	else echo "Note: unsigned (SIGN_PFX not set)"; fi
	docker run --rm -v "$(CURDIR):/repo" -w /repo/dist $(GO_IMAGE) sh -c 'sha256sum *.exe > SHA256SUMS.txt'
	@rm -f web/tsconfig.tsbuildinfo; rmdir web/node_modules 2>/dev/null || true
	@echo "Done: dist/autocert-server.exe, autocert-cli.exe, autocert-agent.exe (+ SHA256SUMS.txt)"

e2e: ## End-to-end suite (Docker): lego, Pebble and BIND against a freshly built image
	sh deploy/e2e/run.sh
