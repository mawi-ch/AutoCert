# 07 – Software Bill of Materials (SBOM) & License Inventory

AutoCert is deliberately developed according to the principle of **minimal external dependencies (supply-chain hardening)**:
- Practically all security, X.509, TLS, CRL, OCSP, ACME JWS, TOTP and network functions are based directly on the audited **Go standard library (`crypto/*`, `net/http`, `encoding/asn1`)**.
- The productive distroless container (`gcr.io/distroless/static-debian12:nonroot`) contains **neither Node.js nor npm, shell or package manager** – the React front end exists only as a statically compiled asset bundle (`HTML/CSS/JS`) inside the Go binary.

The machine-readable **CycloneDX 1.5 SBOM** for vulnerability scanners (e.g. Dependency-Track, Trivy, Grype, GitHub dependency graph) is located in the project root as [`../../SBOM.cdx.json`](../../SBOM.cdx.json).

---

## 1. Go Backend Dependencies (runtime in `autocert-server`, `autocert-cli`, `autocert-agent`)

| Component (`go.mod`) | License | Purpose in AutoCert |
| :--- | :--- | :--- |
| **Go standard library** | `BSD-3-Clause` | AES-256-GCM, ECDSA/RSA/Ed25519, X.509 PKI, RFC 5280 CRL, RFC 6960 OCSP, TLS 1.2/1.3, HTTP/HTTPS |
| `modernc.org/sqlite` | `BSD-3-Clause` | Embedded pure-Go SQLite for single-server operation |
| `golang.org/x/crypto` | `BSD-3-Clause` | `Argon2id` memory-hard password and root CA passphrase derivation |
| `software.sslmate.com/src/go-pkcs12` | `BSD-2-Clause` | Password-protected PKCS#12 (`.pfx` / `.p12`) export & certificate import |


---

## 2. Web UI Dependencies (`web/package.json` – purely static browser bundle)

| Package | License | Type | Purpose |
| :--- | :--- | :--- | :--- |
| `react` & `react-dom` | `MIT` | Static UI asset | Component rendering in the browser |
| `lucide-react` | `ISC` | Static UI asset | Vector icons (SVG) without external font/CDN dependency |
| `qrcode` | `MIT` | Static UI asset | Local offline generation of the TOTP MFA QR code in the browser |
| `tailwindcss` & `@tailwindcss/vite` | `MIT` | Build stage only | Generates the static CSS during the Docker build |
| `typescript` & `vite` | `Apache-2.0` / `MIT` | Build stage only | Type-safe compilation & bundling (not part of the runtime image) |

---

## 3. Container Base Images (`deploy/docker/`)

| Image | Role | Hardening features |
| :--- | :--- | :--- |
| `gcr.io/distroless/static-debian12:nonroot` | **Production runtime** (`autocert-server`) | Runs as `UID 65532`, `read_only: true`, `cap_drop: [ALL]`, no shell (`/bin/sh` deliberately missing) |
| `golang:1.26-alpine` & `node:22-alpine` | **Multi-stage build only** | Discarded after the image build |

---

## 4. Checking / Regenerating the SBOM Automatically (Trivy / Syft / cyclonedx-gomod)

With **Trivy** or **Syft** the built production image can be scanned for vulnerabilities (CVEs) at any time and an up-to-date container SBOM can be derived:

```bash
# 1. Generate a CycloneDX SBOM directly from the finished container image
docker sbom autocert/server:latest --format cyclonedx-json -o SBOM.container.cdx.json

# 2. Run a security scan for known CVEs
trivy image autocert/server:latest
```
