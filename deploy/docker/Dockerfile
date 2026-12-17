# ==============================================================================
# AutoCert – hardened multi-stage Dockerfile
# Stage 1: React 19 + TypeScript + Tailwind CSS v4 build (Node 22 Alpine)
# Stage 2: Go 1.26 static build + automated security & unit tests
# Stage 3: distroless non-root runtime (no Node.js, no shell in operation!)
# ==============================================================================

FROM node:22-alpine@sha256:1314fb30ec37592d5845e5a160d522c0e680972aa534549940b8d73bde88481a AS ui-builder

WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN mkdir -p /internal/ui/dist && npm run check:i18n && npm test && npm run build

FROM golang:1.26-alpine@sha256:d34389256c71ba781b9caf896befc399bc5327885fe91de8d3edf449a6c04b2c AS builder

RUN apk add --no-cache ca-certificates tzdata git

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN rm -rf ./internal/ui/dist/*
COPY --from=ui-builder /internal/ui/dist ./internal/ui/dist

# Enforce all unit & security tests during the image build
RUN CGO_ENABLED=0 go test -v ./...

ARG TARGETARCH=amd64

# Compile static binaries without debug symbols
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/autocert-server ./cmd/autocert-server && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-server-windows-amd64.exe ./cmd/autocert-server && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/autocert-cli ./cmd/autocert-cli && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-linux-amd64 ./cmd/autocert-agent && \
    CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-linux-arm64 ./cmd/autocert-agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/autocert-agent-windows-amd64.exe ./cmd/autocert-agent && \
    mkdir -p /out/data/tls /out/backups

# Optional: agent as a container (site relay / file drop). Build with --target agent;
# the default build (last stage) remains the server.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS agent
ARG TARGETARCH=amd64
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/autocert-agent-linux-${TARGETARCH} /autocert-agent
ENV AUTOCERT_AGENT_CONTAINER=1 \
    AUTOCERT_AGENT_CERT=/run/autocert/agent.crt \
    AUTOCERT_AGENT_KEY=/run/autocert/agent.key \
    AUTOCERT_CA_CERT=/run/autocert/ca.crt
USER 65532:65532
ENTRYPOINT ["/autocert-agent"]

# Minimal, hardened non-root runtime (no shell, no package manager in the container!)
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder --chown=65532:65532 /out/data /data
COPY --from=builder --chown=65532:65532 /out/backups /backups
COPY --from=builder /out/autocert-server /usr/local/bin/autocert-server
COPY --from=builder /out/autocert-cli /usr/local/bin/autocert-cli
COPY --from=builder /out/autocert-agent-linux-amd64 /opt/autocert/releases/autocert-agent-linux-amd64
COPY --from=builder /out/autocert-agent-linux-arm64 /opt/autocert/releases/autocert-agent-linux-arm64
COPY --from=builder /out/autocert-agent-windows-amd64.exe /opt/autocert/releases/autocert-agent-windows-amd64.exe

USER 65532:65532
EXPOSE 8443 8444 8445 8446 8080

ENTRYPOINT ["/usr/local/bin/autocert-server"]
