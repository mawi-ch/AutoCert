#!/bin/sh
# Test steps of the E2E suite; runs in the tools container (curl, openssl, jq, lego) with IP 10.77.0.20.
set -u
API=https://autocert:8443/api/v1
PUB=http://autocert:8080
export LEGO_CA_CERTIFICATES=/data/tls/server.crt
fail=0
TOKEN=""
TENANT=""

ok() { echo "✔ $*"; }
bad() { echo "✘ $*"; fail=1; }
# check <description> <command…>: expects success; refuse: expects rejection
check() { d=$1; shift; if "$@" >/tmp/out 2>&1; then ok "$d"; else bad "$d"; tail -15 /tmp/out | sed 's/^/    /'; fi; }
refuse() { d=$1; shift; if "$@" >/tmp/out 2>&1; then bad "$d (unerwartet erfolgreich)"; else ok "$d"; fi; }
api() { m=$1 p=$2; shift 2; curl -sk -X "$m" "$API$p" -H "Authorization: Bearer $TOKEN" -H "X-Tenant-ID: $TENANT" -H "Content-Type: application/json" "$@"; }
lego_run() { dir=$1; shift; lego run --accept-tos --email e2e@e2e.test --key-type EC256 --path "$dir" --http "$@"; }
leaf() { openssl x509 -in "$(find "$1" -name "$2.crt" ! -name '*issuer*' | head -1)" -out "$3"; }

for _ in $(seq 1 90); do curl -skf "$API/healthz" >/dev/null 2>&1 && break; sleep 2; done

# --- Bootstrap: one-time password, password change, tenant, root and sub-CA ---
PW=$(sed -n 2p /data/initial-admin-password.txt | sed 's/^[^:]*: //')
TOKEN=$(curl -sk "$API/auth/login" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$PW\"}" | jq -r .token)
NEWPW="E2e-$(openssl rand -hex 10)-Aa1!"
TOKEN=$(api POST /auth/change-password -d "{\"current_password\":\"$PW\",\"new_password\":\"$NEWPW\"}" | jq -r .token)
TENANT=$(api GET /tenants | jq -r '.[0].id')
[ -n "$TENANT" ] && [ "$TENANT" != null ] && ok "Bootstrap: Anmeldung und Passwortwechsel" || { bad "Bootstrap"; exit 1; }
RP="Root-$(openssl rand -hex 10)!"
ROOT=$(api POST /pki/root-ca -d "{\"slug\":\"e2e-root\",\"common_name\":\"E2E Root\",\"organization\":\"E2E\",\"key_algorithm\":\"ECDSA-P256\",\"root_passphrase\":\"$RP\",\"validity_years\":2}" | jq -r .id)
SUB=$(api POST /pki/sub-ca -d "{\"root_ca_id\":\"$ROOT\",\"root_passphrase\":\"$RP\",\"slug\":\"e2e-sub\",\"common_name\":\"E2E Sub\",\"organization\":\"E2E\",\"key_algorithm\":\"ECDSA-P256\",\"validity_years\":1}" | jq -r .id)
[ "$SUB" != null ] && ok "PKI: Root- und Sub-CA angelegt" || { bad "PKI: Root/Sub-CA"; exit 1; }

# --- Internal ACME (lego, http-01) ---
DIR=https://autocert:8444/acme/e2e-sub/directory
EAB=$(api POST /acme/eab -d "{\"sub_ca_id\":\"$SUB\",\"description\":\"e2e\",\"allowed_domains\":[\"client.e2e.test\"]}")
check "Intern: EAB + http-01 -> Zertifikat" lego_run /tmp/l1 --server "$DIR" --eab --eab.kid "$(echo "$EAB" | jq -r .kid)" --eab.hmac "$(echo "$EAB" | jq -r .hmac_key)" -d client.e2e.test
refuse "Intern: ohne EAB abgelehnt" lego_run /tmp/l2 --server "$DIR" -d client.e2e.test
api PUT "/pki/cas/$SUB/acme-access" -d '{"open_access":{"allowed_domains":["open.e2e.test"],"allowed_cidrs":["10.77.0.0/24"]}}' >/dev/null
check "Intern: Zugang ohne EAB, erlaubte Domain" lego_run /tmp/l3 --server "$DIR" -d open.e2e.test
refuse "Intern: Zugang ohne EAB, fremde Domain abgelehnt" lego_run /tmp/l4 --server "$DIR" -d foreign.e2e.test

# dns-01 via BIND (lego RFC 2136), wildcard without prior approval
DEAB=$(api POST /acme/eab -d "{\"sub_ca_id\":\"$SUB\",\"description\":\"dns\",\"allowed_domains\":[\"*.dns.e2e.test\"]}")
dns01() {
  DNSUPDATE_NAMESERVER=10.77.0.53:53 DNSUPDATE_TSIG_ALGORITHM=hmac-sha256. DNSUPDATE_TSIG_KEY=autocert-e2e. DNSUPDATE_TSIG_SECRET="$(cat /certs/tsig.b64)" DNSUPDATE_ZONES=e2e.test \
    lego run --accept-tos --email e2e@e2e.test --key-type EC256 --path /tmp/l7 --server "$DIR" --dns dnsupdate --dns.resolvers 10.77.0.53:53 \
    --eab --eab.kid "$(echo "$DEAB" | jq -r .kid)" --eab.hmac "$(echo "$DEAB" | jq -r .hmac_key)" -d '*.dns.e2e.test' &&
    openssl x509 -in "$(find /tmp/l7 -name '*.crt' ! -name '*issuer*' | head -1)" -noout -ext subjectAltName | grep -q 'DNS:\*.dns.e2e.test'
}
check "Intern: dns-01 (RFC 2136) -> Wildcard-Zertifikat" dns01

# DNS check: CAA tree climbing finds the record of the parent level (RFC 8659)
caacheck() {
  api POST /dns-check -d '{"domain":"www.caa-blocked.e2e.test"}' | tee /dev/stderr |
    jq -e '.results[] | select(.check=="caa") | .code=="caa_issuer_unknown" and .args.name=="caa-blocked.e2e.test" and (.args.values|contains("other.ca"))'
}
check "DNS: CAA-Eintrag der Elternebene gefunden" caacheck

# --- CDP/OCSP/AIA, revocation ---
leaf /tmp/l1 client.e2e.test /tmp/leaf.pem
fetch_ca() { curl -sf "$PUB/ca/e2e-sub.crt" | openssl x509 -inform DER -out /tmp/sub.pem && curl -sf "$PUB/ca/e2e-root.pem" -o /tmp/root.pem && openssl x509 -in /tmp/root.pem -noout; }
check "AIA: CA-Zertifikate auf :8080 abrufbar" fetch_ca
urls() { t=$(openssl x509 -in /tmp/leaf.pem -noout -text); echo "$t" | grep -q "URI:$PUB/crl/e2e-sub.crl" && echo "$t" | grep -q "OCSP - URI:$PUB/ocsp/e2e-sub" && echo "$t" | grep -q "CA Issuers - URI:$PUB/ca/e2e-sub.crt"; }
check "Zertifikat enthält CDP, OCSP und AIA" urls
ocsp_is() { openssl ocsp -issuer /tmp/sub.pem -cert /tmp/leaf.pem -url "$PUB/ocsp/e2e-sub" -CAfile /tmp/root.pem -verify_other /tmp/sub.pem >/tmp/ocsp 2>&1; cat /tmp/ocsp; grep -q "Response verify OK" /tmp/ocsp && grep -q ": $1" /tmp/ocsp; }
check "OCSP: good (Signatur geprüft)" ocsp_is good
SERIAL=$(openssl x509 -in /tmp/leaf.pem -noout -serial | cut -d= -f2)
ID=$(api GET /certificates | jq -r '.[] | select(.common_name=="client.e2e.test") | .id' | head -1)
check "Sperren über die API" sh -c "[ \"\$(curl -sk -o /dev/null -w '%{http_code}' -X POST '$API/certificates/$ID/revoke' -H 'Authorization: Bearer $TOKEN' -H 'X-Tenant-ID: $TENANT' -d '{\"reason\":1}')\" = 200 ]"
in_crl() { curl -sf "$PUB/crl/e2e-sub.crl" | openssl crl -inform DER -CAfile /tmp/sub.pem -noout -text | grep -qi "$SERIAL"; }
check "CRL enthält die Seriennummer" in_crl
check "OCSP: revoked" ocsp_is revoked

# --- Public: Pebble + DNS-01 via BIND (RFC 2136, TSIG) ---
ACC=$(api POST /acme/accounts -d '{"name":"pebble","preset":"custom","directory_url":"https://pebble:14000/dir","email":"e2e@e2e.test"}' | jq -r .id)
DP=$(api POST /dns-providers -d "{\"name\":\"bind\",\"provider_code\":\"rfc2136\",\"propagation_timeout_seconds\":60,\"credentials\":{\"nameserver\":\"10.77.0.53:53\",\"zone\":\"e2e.test\",\"tsig_key_name\":\"autocert-e2e.\",\"tsig_secret_hex\":\"$(cat /certs/tsig.hex)\"}}" | jq -r .id)
[ "$ACC" != null ] && [ "$DP" != null ] && ok "Öffentlich: ACME-Konto (Pebble) und DNS-Provider (BIND)" || bad "Öffentlich: Konto/Provider ($ACC/$DP)"
# wait_job <job_id>: waits for an order/DNS test job to finish, prints it as JSON; success = status ok
wait_job() {
  for _ in $(seq 1 120); do
    api GET "/acme-jobs/$1" >/tmp/job.json
    [ "$(jq -r .status /tmp/job.json)" != running ] && break
    sleep 2
  done
  cat /tmp/job.json; [ "$(jq -r .status /tmp/job.json)" = ok ]
}
dnstest() { wait_job "$(api POST "/dns-providers/$DP/test" -d '{"domain":"dnstest.e2e.test"}' | jq -r .job_id)" | jq -e '[.steps[].code] | index("propagation_ok")'; }
check "Öffentlich: DNS-01-Testlauf gegen BIND" dnstest
redundant() { [ "$(api POST /certificates/public -o /dev/null -w '%{http_code}' -d "{\"name\":\"r\",\"common_name\":\"*.e2e.test\",\"san_dns\":[\"*.e2e.test\",\"www.e2e.test\"],\"key_algorithm\":\"ECDSA-P256\",\"acme_account_id\":\"$ACC\",\"dns_provider_id\":\"$DP\"}")" = 400 ]; }
check "Öffentlich: vom Wildcard abgedeckter Name -> 400" redundant
order() {
  JOB=$(api POST /certificates/public -d "{\"name\":\"www\",\"common_name\":\"www.e2e.test\",\"san_dns\":[\"www.e2e.test\"],\"key_algorithm\":\"ECDSA-P256\",\"acme_account_id\":\"$ACC\",\"dns_provider_id\":\"$DP\"}" | jq -r .job_id)
  CID=$(wait_job "$JOB" | jq -r '.cert_id // empty'); [ -n "$CID" ] || { cat /tmp/job.json; return 1; }
  api GET "/certificates/$CID" | jq -r .cert_pem | openssl x509 -noout -issuer | grep -qi pebble
}
check "Öffentlich: Bestellung über Pebble mit DNS-01 (Job bis ok)" order
PEAB=$(api POST /acme/eab -d "{\"dns_provider_id\":\"$DP\",\"description\":\"proxy\",\"allowed_domains\":[\"proxy.e2e.test\"]}")
proxy() {
  lego_run /tmp/l5 --server "https://autocert:8444/acme/public/$DP/directory" --eab --eab.kid "$(echo "$PEAB" | jq -r .kid)" --eab.hmac "$(echo "$PEAB" | jq -r .hmac_key)" -d proxy.e2e.test &&
    leaf /tmp/l5 proxy.e2e.test /tmp/proxy.pem && openssl x509 -in /tmp/proxy.pem -noout -issuer | grep -qi pebble
}
check "Proxy: lego über AutoCert -> Pebble" proxy
samekey() { k=$(find /tmp/l5 -name "proxy.e2e.test.key" | head -1); [ "$(openssl pkey -in "$k" -pubout)" = "$(openssl x509 -in /tmp/proxy.pem -noout -pubkey)" ]; }
check "Proxy: Zertifikat passt zum Schlüssel des Clients" samekey

# --- Renew with the same values, old certificate revoked immediately ---
renew() {
  IID=$(api POST /certificates/internal -d "{\"name\":\"ren\",\"sub_ca_id\":\"$SUB\",\"profile\":\"tls_server\",\"common_name\":\"ren.e2e.test\",\"san_dns\":[\"ren.e2e.test\"],\"key_algorithm\":\"ECDSA-P256\",\"validity_days\":30,\"owner\":\"ops\"}" | jq -r .id)
  NID=$(api POST "/certificates/$IID/renew" -d '{"revoke_after_days":0}' | jq -r .id)
  [ "$NID" != null ] && [ "$NID" != "$IID" ] &&
    [ "$(api GET "/certificates/$IID" | jq -r .status)" = revoked ] &&
    [ "$(api GET "/certificates/$NID" | jq -r '.common_name + "|" + .owner')" = "ren.e2e.test|ops" ]
}
check "Erneuern: gleiche Werte, altes Zertifikat gesperrt" renew

# --- Extension modules: example modules from docs/examples against the test API (modapi) ---
modzip() { rm -rf /tmp/m && mkdir /tmp/m && cp "/examples/$1/module.json" /tmp/m/ && (cd /tmp/m && zip -q autocert-module.zip module.json) && printf '{"zip_base64":"%s"}' "$(base64 -w0 /tmp/m/autocert-module.zip)"; }
modinstall() {
  api POST /modules/upload -d "$(modzip "$1")" | jq -e '.status=="inactive"' >/dev/null &&
    [ "$(api POST "/modules/$2/activate" -o /dev/null -w '%{http_code}')" = 400 ] && # unsigned without confirmation
    api POST "/modules/$2/activate" -d '{"confirm_unsigned":true}' | jq -e '.status=="active"'
}
check "Module: DNS-Beispielmodul hochladen und freigeben" modinstall module-dns-generic-rest autocert-examples.generic-rest-dns
check "Module: Zielsystem-Beispielmodul hochladen und freigeben" modinstall module-target-generic-rest autocert-examples.generic-rest-target
moddns() {
  MDP=$(api POST /dns-providers -d '{"name":"modul","provider_code":"module:autocert-examples.generic-rest-dns","propagation_timeout_seconds":60,"credentials":{"base_url":"https://10.77.0.30:8443","api_key":"e2e-dns-key","insecure_skip_tls":"true"}}' | jq -r .id)
  wait_job "$(api POST "/dns-providers/$MDP/test" -d '{"domain":"modtest.e2e.test"}' | jq -r .job_id)" | jq -e '[.steps[].code] | index("propagation_ok") and index("cleanup")'
}
check "Module: DNS-01-Testlauf über das DNS-Modul" moddns
modtarget() {
  TID=$(api POST /targets -d "{\"name\":\"modul\",\"connector_type\":\"module:autocert-examples.generic-rest-target\",\"execution_mode\":\"direct\",\"assigned_cert_id\":\"$NID\",\"config\":{\"base_url\":\"https://10.77.0.30:8443\",\"insecure_skip_tls\":true},\"credentials\":{\"username\":\"deployer\",\"password\":\"e2e-target-pass\"}}" | jq -r .id)
  api POST "/targets/$TID/deploy" | tee /dev/stderr | jq -e '.object_name' >/dev/null &&
    curl -sk "https://10.77.0.30:8443/api/certificates/$(api GET "/certificates/$NID" | jq -r .name)" | jq -e '.has_cert and .has_key'
}
check "Module: Zertifikat über das Zielsystem-Modul ausgerollt" modtarget
inuse() { [ "$(api DELETE /modules/autocert-examples.generic-rest-dns -o /dev/null -w '%{http_code}')" = 409 ]; }
check "Module: genutztes Modul lässt sich nicht entfernen (409)" inuse

[ "$fail" -eq 0 ] && echo "E2E: alle Schritte bestanden" || echo "E2E: FEHLGESCHLAGEN"
exit "$fail"
