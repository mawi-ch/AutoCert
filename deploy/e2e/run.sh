#!/bin/sh
# make e2e: builds the images, starts AutoCert, Pebble and BIND and runs test.sh in the tools container.
# Always cleans up (down -v); the maintainer's instance and its volumes stay untouched.
set -u
cd "$(dirname "$0")"
c="docker compose -f docker-compose.yml"
trap '$c --profile test down -v --remove-orphans >/dev/null 2>&1' EXIT
$c up -d --build autocert bind pebble modapi || exit 1
$c --profile test run --rm tools
rc=$?
[ "$rc" -eq 0 ] || $c logs --tail 60 autocert pebble bind modapi
exit "$rc"
