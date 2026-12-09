# ==============================================================================
# AutoCert – Gehärtetes Multi-Stage Dockerfile
# Stage 1: React 19 + TypeScript + Tailwind CSS v4 Build (Node 22 Alpine)
# Stage 2: Go 1.26 Static Build + Automated Security & Unit Tests
# Stage 3: Distroless Non-Root Runtime (kein Node.js, keine Shell im Betrieb!)
# ==============================================================================

FROM node:22-alpine AS ui-builder

WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p /internal/ui/dist && npm run check:i18n && npm run build

FROM golang:1.26-alpine AS builder

RUN apk add --no-cache ca-certificates tzdata git

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download || true
COPY . .
RUN rm -rf ./internal/ui/dist/*
COPY --from=ui-builder /internal/ui/dist ./internal/ui/dist
RUN go mod tidy

# Alle Unit- & Sicherheits-Tests während des Image-Builds erzwingen
RUN CGO_ENABLED=0 go test -v ./...

# Statische Binaries ohne Debug-Symbole kompilieren
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-server ./cmd/autocert-server && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-server-windows-amd64.exe ./cmd/autocert-server && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-cli ./cmd/autocert-cli && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-linux-amd64 ./cmd/autocert-agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-windows-amd64.exe ./cmd/autocert-agent && \
    mkdir -p /out/data/tls /out/backups

# Optional: Agent als Container (Site-Relay / Dateiablage). Bauen mit --target agent;
# der Standard-Build (letzte Stage) bleibt der Server.
FROM gcr.io/distroless/static-debian12:nonroot AS agent
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/autocert-agent-linux-amd64 /autocert-agent
ENV AUTOCERT_AGENT_CONTAINER=1 \
    AUTOCERT_AGENT_CERT=/run/autocert/agent.crt \
    AUTOCERT_AGENT_KEY=/run/autocert/agent.key \
    AUTOCERT_CA_CERT=/run/autocert/ca.crt
USER 65532:65532
ENTRYPOINT ["/autocert-agent"]

# Minimale, gehärtete Non-Root Runtime (keine Shell, kein Paketmanager im Container!)
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder --chown=65532:65532 /out/backups /backups
COPY --from=builder /out/autocert-server /usr/local/bin/autocert-server
COPY --from=builder /out/autocert-cli /usr/local/bin/autocert-cli
COPY --from=builder /out/autocert-agent-linux-amd64 /opt/autocert/releases/autocert-agent-linux-amd64
COPY --from=builder /out/autocert-agent-windows-amd64.exe /opt/autocert/releases/autocert-agent-windows-amd64.exe

USER 65532:65532
EXPOSE 8443 8444 8445 8080

ENTRYPOINT ["/usr/local/bin/autocert-server"]
