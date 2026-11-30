#!/usr/bin/env bash
# ==============================================================================
# AutoCert – Wartungsfreier Container-Updater mit Vorab-Backup & Auto-Rollback
# Einbindung per systemd-Timer (z. B. wöchentlich im Wartungsfenster So 03:00)
# ==============================================================================
set -euo pipefail

PROJECT_DIR="${AUTOCERT_DIR:-/opt/autocert}"
COMPOSE_FILE="${PROJECT_DIR}/deploy/docker/docker-compose.yml"
ENV_FILE="${PROJECT_DIR}/.env"
BACKUP_TS="$(date -u +%Y%m%d_%H%M%S)"
BACKUP_FILE="${PROJECT_DIR}/backups/pre_update_${BACKUP_TS}.sql.gpg"

cd "${PROJECT_DIR}"

echo "[1/4] Erstelle verschlüsseltes Datenbank-Vorab-Backup (${BACKUP_FILE})..."
docker compose -f "${COMPOSE_FILE}" --env-file "${ENV_FILE}" exec -T postgres \
  pg_dump -U "${POSTGRES_USER:-autocert}" "${POSTGRES_DB:-autocert}" | \
  gpg --batch --yes --symmetric --cipher-algo AES256 \
      --passphrase-file "${PROJECT_DIR}/secrets/autocert_master_key" \
      -o "${BACKUP_FILE}"
chmod 0600 "${BACKUP_FILE}"

PREV_IMAGE_ID="$(docker inspect --format='{{.Image}}' autocert-autocert-server-1 2>/dev/null || true)"

echo "[2/4] Baue / lade aktualisiertes Container-Image..."
docker compose -f "${COMPOSE_FILE}" --env-file "${ENV_FILE}" pull || true
docker compose -f "${COMPOSE_FILE}" --env-file "${ENV_FILE}" up -d --build

echo "[3/4] Prüfe Healthcheck auf Port 8080 (/healthz)..."
HEALTH_OK=0
for _ in $(seq 1 15); do
  if curl -fsS http://127.0.0.1:8080/healthz >/dev/null 2>&1; then
    HEALTH_OK=1
    break
  fi
  sleep 2
done

if [ "${HEALTH_OK}" -ne 1 ]; then
  echo "[FEHLER] Healthcheck fehlgeschlagen! Führe sofortiges Rollback auf vorheriges Image durch..."
  if [ -n "${PREV_IMAGE_ID}" ]; then
    docker tag "${PREV_IMAGE_ID}" autocert/server:latest
    docker compose -f "${COMPOSE_FILE}" --env-file "${ENV_FILE}" up -d --no-build
  fi
  exit 1
fi

echo "[4/4] Update erfolgreich abgeschlossen & Healthcheck OK."
