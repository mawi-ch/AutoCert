# ==============================================================================
# AutoCert – Gehärtetes Multi-Stage Distroless/Non-Root Dockerfile
# Kompiliert Server, CLI & Multi-Platform Agenten ohne Runtime-Abhängigkeiten
# ==============================================================================

FROM golang:1.24-alpine AS builder

RUN apk add --no-cache ca-certificates tzdata git

WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download || true
COPY . .
RUN go mod tidy

# Alle Unit- & Sicherheits-Tests während des Image-Builds erzwingen
RUN CGO_ENABLED=0 go test -v ./...

# Statische Binaries ohne Debug-Symbole kompilieren
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-server ./cmd/autocert-server && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-cli ./cmd/autocert-cli && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-linux-amd64 ./cmd/autocert-agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-windows-amd64.exe ./cmd/autocert-agent && \
    mkdir -p /out/data/tls /out/backups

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
EXPOSE 8443 8444 8080

ENTRYPOINT ["/usr/local/bin/autocert-server"]
