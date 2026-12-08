#!/bin/sh
# Erzeugt bei jedem Lauf frisch: Test-CA + TLS-Zertifikat für Pebble, TSIG-Schlüssel und die BIND-Zone e2e.test.
set -eu
cd /certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=AutoCert E2E Test CA" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=pebble" -keyout pebble.key -out pebble.csr 2>/dev/null
printf 'subjectAltName=DNS:pebble\n' > san.ext
openssl x509 -req -in pebble.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile san.ext -out pebble.pem 2>/dev/null
cat > pebble.json <<JSON
{"pebble": {"listenAddress": "0.0.0.0:14000", "managementListenAddress": "0.0.0.0:15000",
  "certificate": "/certs/pebble.pem", "privateKey": "/certs/pebble.key", "httpPort": 80, "tlsPort": 443,
  "ocspResponderURL": "", "externalAccountBindingRequired": false}}
JSON

openssl rand -out tsig.bin 32
od -An -tx1 tsig.bin | tr -d ' \n' > tsig.hex
base64 -w0 tsig.bin > tsig.b64
mkdir -p bind
cat > bind/named.conf <<CONF
options { directory "/certs/bind"; listen-on { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; pid-file none; };
key "autocert-e2e." { algorithm hmac-sha256; secret "$(base64 -w0 tsig.bin)"; };
zone "e2e.test" { type primary; file "e2e.test.zone"; allow-update { key "autocert-e2e."; }; };
CONF
cat > bind/e2e.test.zone <<ZONE
\$TTL 30
@       SOA ns.e2e.test. admin.e2e.test. 1 60 60 600 30
@       NS  ns
ns      A   10.77.0.53
client  A   10.77.0.20
open    A   10.77.0.20
foreign A   10.77.0.20
caa-blocked CAA 0 issue "other.ca"
ZONE
chmod 644 ./*.pem ./*.key ./*.json tsig.hex tsig.b64
chmod -R a+rwX bind
echo "init: Test-CA, Pebble-Zertifikat, TSIG und Zone erzeugt"
