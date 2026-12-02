# AutoCert – Entwickler-Kommandos. `make help` zeigt alle Ziele.
# Ohne lokale Go-/Node-Toolchain: Ziele mit Präfix docker- (nur Docker erforderlich).

GO_IMAGE   ?= golang:1.26-alpine
NODE_IMAGE ?= node:22-alpine
STATICCHECK_VERSION ?= v0.6.1
COMPOSE    ?= docker compose -f deploy/docker/docker-compose.yml --env-file .env

.DEFAULT_GOAL := help
.PHONY: help check fmt vet vuln lint test web-install web-check web-build build up docker-check docker-go docker-web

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

up: ## Stack starten (Server + PostgreSQL)
	$(COMPOSE) up -d --build

docker-go: ## Go-Prüfungen im Container (gofmt, vet, staticcheck, Tests)
	docker run --rm -v "$(CURDIR):/repo" -w /repo $(GO_IMAGE) sh -c \
	  'apk add --no-cache git >/dev/null && test -z "$$(gofmt -l cmd internal docs)" && go vet ./... && go install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) && /go/bin/staticcheck ./... && go test ./...'

docker-web: ## Web-Prüfungen im Container (tsc + i18n)
	docker run --rm -v "$(CURDIR)/web:/web" -w /web $(NODE_IMAGE) sh -c 'npm ci --no-audit --no-fund && npm run check'

docker-check: docker-go docker-web ## Alle Prüfungen nur mit Docker
