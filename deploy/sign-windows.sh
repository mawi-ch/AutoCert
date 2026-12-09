#!/bin/sh
# Signs Windows binaries via Authenticode with osslsigncode (optional; without a certificate they stay unsigned).
# Usage: sign-windows.sh <certificate.pfx> <password file> <file.exe>...
# SIGN_TIMESTAMP_URL (RFC 3161, e.g. http://timestamp.digicert.com) keeps the signature valid beyond the expiry of the
# certificate; without a timestamp it becomes invalid together with the certificate.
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
