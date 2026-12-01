# Software Bill of Materials (SBOM) & Components

AutoCert ships a machine-readable **CycloneDX 1.5 SBOM** (`SBOM.cdx.json`) in the repository root.

## Core Runtime & Licenses

- **Go Runtime & Drivers:** `github.com/jackc/pgx/v5` (MIT), `golang.org/x/crypto` (BSD-3-Clause), `software.sslmate.com/src/go-pkcs12` (BSD-2-Clause)
- **Embedded WebGUI (Build-Time Only):** React 19, `lucide-react` (ISC), `qrcode` (MIT), Tailwind CSS v4 (MIT), Vite (MIT)
- **Hardened Container:** `gcr.io/distroless/static-debian12:nonroot` (UID `65532`, no shell, no package manager) + `postgres:17-alpine` (PostgreSQL License)

All components use permissive enterprise-friendly licenses (MIT, BSD, ISC, PostgreSQL) with zero GPL/AGPL dependencies.
