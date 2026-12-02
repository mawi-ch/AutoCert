# 07 – Software Bill of Materials (SBOM) & Lizenzverzeichnis

AutoCert ist bewusst nach dem Prinzip **minimaler externer Abhängigkeiten (Supply-Chain-Härtung)** entwickelt:
- Nahezu sämtliche Sicherheits-, X.509-, TLS-, CRL-, OCSP-, ACME-JWS-, TOTP- und Netzwerk-Funktionen basieren direkt auf der geprüften **Go Standard Library (`crypto/*`, `net/http`, `encoding/asn1`)**.
- Im produktiven Distroless-Container (`gcr.io/distroless/static-debian12:nonroot`) befinden sich **weder Node.js noch npm, Shell oder Paketmanager** – das React-Frontend liegt ausschliesslich als statisch kompiliertes Asset-Bundle (`HTML/CSS/JS`) innerhalb des Go-Binaries vor.

Die maschinenlesbare **CycloneDX 1.5 SBOM** für Vulnerability-Scanner (z. B. Dependency-Track, Trivy, Grype, GitHub Dependency Graph) liegt im Projektstamm unter [`../../SBOM.cdx.json`](../../SBOM.cdx.json).

---

## 1. Go-Backend-Abhängigkeiten (Laufzeit in `autocert-server`, `autocert-cli`, `autocert-agent`)

| Komponente (`go.mod`) | Version | Lizenz | Einsatzzweck in AutoCert |
| :--- | :--- | :--- | :--- |
| **Go Standard Library** | `1.26.x` | `BSD-3-Clause` | AES-256-GCM, ECDSA/RSA/Ed25519, X.509 PKI, RFC-5280 CRL, RFC-6960 OCSP, TLS 1.2/1.3, HTTP/HTTPS |
| `github.com/jackc/pgx/v5` | `v5.13.0` | `MIT` | Offizieller Pure-Go PostgreSQL-17-Treiber & Transaktions-Pool (inkl. Row-Level Security) |
| `modernc.org/sqlite` | `v1.64.0` | `BSD-3-Clause` | Eingebettetes Pure-Go SQLite für den Einzelserver-Betrieb |
| `golang.org/x/crypto` | `v0.59.0` | `BSD-3-Clause` | `Argon2id` Memory-Hard Passwort- und Root-CA-Passphrase-Ableitung |
| `software.sslmate.com/src/go-pkcs12` | `v0.7.4` | `BSD-2-Clause` | Passwortgeschützter PKCS#12 (`.pfx` / `.p12`) Export & Zertifikats-Import |

*(Transitive Unterpakete von `pgx/v5` und `go-pkcs12`: `jackc/puddle/v2` MIT, `jackc/pgpassfile` MIT, `jackc/pgservicefile` MIT, `golang.org/x/sync` BSD-3-Clause, `golang.org/x/text` BSD-3-Clause).*

---

## 2. WebGUI-Abhängigkeiten (`web/package.json` – rein statisches Browser-Bundle)

| Paket | Version | Lizenz | Typ | Einsatzzweck |
| :--- | :--- | :--- | :--- | :--- |
| `react` & `react-dom` | `19.0.0` | `MIT` | Statisches UI-Asset | Komponenten-Rendering im Browser |
| `lucide-react` | `^0.475.0` | `ISC` | Statisches UI-Asset | Vektor-Icons (SVG) ohne externe Font-/CDN-Abhängigkeit |
| `qrcode` | `^1.5.4` | `MIT` | Statisches UI-Asset | Lokale Offline-Generierung des TOTP-MFA-QR-Codes im Browser |
| `tailwindcss` & `@tailwindcss/vite` | `^4.0.9` | `MIT` | Nur Build-Stage | Generiert das statische CSS beim Docker-Build |
| `typescript` & `vite` | `5.7.x` / `6.x` | `Apache-2.0` / `MIT` | Nur Build-Stage | Typsichere Kompilierung & Bundling (nicht im Laufzeit-Image enthalten) |

---

## 3. Container-Basis-Images (`deploy/docker/`)

| Image | Rolle | Härtungsmerkmale |
| :--- | :--- | :--- |
| `gcr.io/distroless/static-debian12:nonroot` | **Produktiv-Laufzeit** (`autocert-server`) | Läuft als `UID 65532`, `read_only: true`, `cap_drop: [ALL]`, keine Shell (`/bin/sh` fehlt bewusst) |
| `postgres:17-alpine` | **Datenbank** (`postgres`) | Isoliertes `internal: true` Docker-Backend-Netzwerk, keine Host-Port-Exponierung |
| `golang:1.26-alpine` & `node:22-alpine` | **Nur Multi-Stage-Build** | Werden nach dem Image-Build verworfen |

---

## 4. SBOM automatisiert prüfen / neu generieren (Trivy / Syft / Cyclonedx-gomod)

Mit **Trivy** oder **Syft** lässt sich das gebaute Produktiv-Image jederzeit auf Schwachstellen (CVEs) prüfen und eine tagesaktuelle Container-SBOM ableiten:

```bash
# 1. CycloneDX SBOM direkt aus dem fertigen Container-Image erzeugen
docker sbom autocert/server:latest --format cyclonedx-json -o SBOM.container.cdx.json

# 2. Sicherheits-Scan auf bekannte CVEs ausführen
trivy image autocert/server:latest
```
