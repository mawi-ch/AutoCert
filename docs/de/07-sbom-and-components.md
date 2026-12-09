# 07 – Software Bill of Materials (SBOM) & Lizenzverzeichnis

AutoCert ist bewusst nach dem Prinzip **minimaler externer Abhängigkeiten (Supply-Chain-Härtung)** entwickelt:
- Nahezu sämtliche Sicherheits-, X.509-, TLS-, CRL-, OCSP-, ACME-JWS-, TOTP- und Netzwerk-Funktionen basieren direkt auf der geprüften **Go Standard Library (`crypto/*`, `net/http`, `encoding/asn1`)**.
- Im produktiven Distroless-Container (`gcr.io/distroless/static-debian12:nonroot`) befinden sich **weder Node.js noch npm, Shell oder Paketmanager** – das React-Frontend liegt ausschliesslich als statisch kompiliertes Asset-Bundle (`HTML/CSS/JS`) innerhalb des Go-Binaries vor.

Die maschinenlesbare **CycloneDX-SBOM** (mit exakten Versionen, erzeugt durch `make sbom` und bei jedem Release angehängt) für Vulnerability-Scanner (z. B. Dependency-Track, Trivy, Grype, GitHub Dependency Graph) liegt im Projektstamm unter [`../../SBOM.cdx.json`](../../SBOM.cdx.json).

---

## 1. Go-Backend-Abhängigkeiten (Laufzeit in `autocert-server`, `autocert-cli`, `autocert-agent`)

| Komponente (`go.mod`) | Lizenz | Einsatzzweck in AutoCert |
| :--- | :--- | :--- |
| **Go Standard Library** | `BSD-3-Clause` | AES-256-GCM, ECDSA/RSA/Ed25519, X.509 PKI, RFC-5280 CRL, RFC-6960 OCSP, TLS 1.2/1.3, HTTP/HTTPS |
| `modernc.org/sqlite` | `BSD-3-Clause` | Eingebettetes Pure-Go SQLite für den Einzelserver-Betrieb |
| `golang.org/x/crypto` | `BSD-3-Clause` | `Argon2id` Key-Derivation sowie nativer SSH-Client (`ssh`) für NGINX/Apache/HAProxy/SFTP |
| `github.com/Azure/go-ntlmssp` | `MIT` | NTLM-Authentisierung für agentenlose Windows-WinRM-Ziele (HTTPS Port 5986) |
| `golang.org/x/sys` | `BSD-3-Clause` | Systemaufrufe für Datei-/Dienst-Funktionen unter Windows und Linux |
| `software.sslmate.com/src/go-pkcs12` | `BSD-2-Clause` | Passwortgeschützter PKCS#12 (`.pfx` / `.p12`) Export & Zertifikats-Import |


---

## 2. WebGUI-Abhängigkeiten (`web/package.json` – rein statisches Browser-Bundle)

| Paket | Lizenz | Typ | Einsatzzweck |
| :--- | :--- | :--- | :--- |
| `react` & `react-dom` | `MIT` | Statisches UI-Asset | Komponenten-Rendering im Browser |
| `lucide-react` | `ISC` | Statisches UI-Asset | Vektor-Icons (SVG) ohne externe Font-/CDN-Abhängigkeit |
| `qrcode` | `MIT` | Statisches UI-Asset | Lokale Offline-Generierung des TOTP-MFA-QR-Codes im Browser |
| `tailwindcss` & `@tailwindcss/vite` | `MIT` | Nur Build-Stage | Generiert das statische CSS beim Docker-Build |
| `typescript` & `vite` | `Apache-2.0` / `MIT` | Nur Build-Stage | Typsichere Kompilierung & Bundling (nicht im Laufzeit-Image enthalten) |

---

## 3. Container-Basis-Images (`deploy/docker/`)

| Image | Rolle | Härtungsmerkmale |
| :--- | :--- | :--- |
| `gcr.io/distroless/static-debian12:nonroot` | **Produktiv-Laufzeit** (`autocert-server`) | Läuft als `UID 65532`, `read_only: true`, `cap_drop: [ALL]`, keine Shell (`/bin/sh` fehlt bewusst) |
| `golang:1.26-alpine` & `node:22-alpine` | **Nur Multi-Stage-Build** | Werden nach dem Image-Build verworfen |

---

## 4. SBOM automatisiert prüfen / neu generieren (Trivy / Syft / Cyclonedx-gomod)

`make sbom` erzeugt `SBOM.cdx.json` per Syft (Docker) aus `go.mod` und `web/package-lock.json` (nur Laufzeitpakete); der Release-Workflow macht dasselbe. Zusätzlich lässt sich mit **Trivy** oder **Syft** das gebaute Produktiv-Image jederzeit auf Schwachstellen (CVEs) prüfen und eine tagesaktuelle Container-SBOM ableiten:

```bash
# 1. CycloneDX SBOM direkt aus dem fertigen Container-Image erzeugen
docker sbom autocert/server:latest --format cyclonedx-json -o SBOM.container.cdx.json

# 2. Sicherheits-Scan auf bekannte CVEs ausführen
trivy image autocert/server:latest
```
