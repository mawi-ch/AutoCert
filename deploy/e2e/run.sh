#!/bin/sh
# make e2e: baut die Images, startet AutoCert, Pebble und BIND und führt test.sh im Tools-Container aus.
# Räumt immer auf (down -v); die Instanz des Maintainers und deren Volumes bleiben unberührt.
set -u
cd "$(dirname "$0")"
c="docker compose -f docker-compose.yml"
trap '$c --profile test down -v --remove-orphans >/dev/null 2>&1' EXIT
$c up -d --build autocert bind pebble modapi || exit 1
$c --profile test run --rm tools
rc=$?
[ "$rc" -eq 0 ] || $c logs --tail 60 autocert pebble bind modapi
exit "$rc"
