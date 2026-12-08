#!/bin/sh
# Signiert Windows-Binaries per Authenticode mit osslsigncode (optional; ohne Zertifikat bleiben sie unsigniert).
# Aufruf: sign-windows.sh <zertifikat.pfx> <passwortdatei> <datei.exe>...
# SIGN_TIMESTAMP_URL (RFC 3161, z. B. http://timestamp.digicert.com) hält die Signatur über den Ablauf des
# Zertifikats hinaus gültig; ohne Zeitstempel wird sie mit dem Zertifikat ungültig.
set -eu
pfx=$1 passfile=$2
shift 2
for f in "$@"; do
  if [ -n "${SIGN_TIMESTAMP_URL:-}" ]; then
    osslsigncode sign -pkcs12 "$pfx" -readpass "$passfile" -h sha256 -n AutoCert -ts "$SIGN_TIMESTAMP_URL" -in "$f" -out "$f.signed"
  else
    osslsigncode sign -pkcs12 "$pfx" -readpass "$passfile" -h sha256 -n AutoCert -in "$f" -out "$f.signed"
  fi
  mv "$f.signed" "$f"
  echo "signiert: $f"
done
