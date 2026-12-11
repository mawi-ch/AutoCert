#!/usr/bin/env bash
# ==============================================================================
# AutoCert – hardened Linux VM base setup (Debian 12 / Ubuntu 24.04 minimal)
# Sets up automatic OS security updates and strict 3-zone firewall rules
# ==============================================================================
set -euo pipefail

ADMIN_MGMT_CIDR="${1:-10.0.0.0/8}"
SERVER_LAN_CIDR="${2:-10.0.0.0/8}"
CRL_CLIENT_CIDR="${3:-${SERVER_LAN_CIDR}}"

echo "[1/4] Updating system packages & enabling unattended security upgrades..."
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ca-certificates curl gnupg ufw unattended-upgrades apt-listchanges openssl

cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF

echo "[2/4] Hardening the firewall (UFW) – NO inbound ports from the internet!"
ufw --force reset
ufw default deny incoming
ufw default allow outgoing

# SSH & admin web UI (8443) ONLY from the approved admin/jump host network!
ufw allow from "${ADMIN_MGMT_CIDR}" to any port 22 proto tcp comment 'SSH Admin Mgmt'
ufw allow from "${ADMIN_MGMT_CIDR}" to any port 8443 proto tcp comment 'AutoCert Admin UI & CLI'

# Internal ACME & agent/site relay ports from the server/agent network
ufw allow from "${SERVER_LAN_CIDR}" to any port 8444 proto tcp comment 'AutoCert Internal ACME'
ufw allow from "${SERVER_LAN_CIDR}" to any port 8446 proto tcp comment 'AutoCert Agent mTLS'
# Optional Windows CA / AD auto-enrollment (uncomment when WinCA module is enabled):
# ufw allow from "${SERVER_LAN_CIDR}" to any port 8445 proto tcp comment 'AutoCert WinCA CEP/CES'

# RFC 5280 CRL & OCSP (8080 HTTP read-only) restricted to internal client CIDR
ufw allow from "${CRL_CLIENT_CIDR}" to any port 8080 proto tcp comment 'AutoCert Read-Only CRL & OCSP'

ufw --force enable

echo "[3/4] Preparing the secure master KEK secret (600)..."
install -d -m 0700 /opt/autocert/secrets /opt/autocert/data /opt/autocert/backups
if [ ! -f /opt/autocert/secrets/autocert_master_key ]; then
  openssl rand -hex 32 > /opt/autocert/secrets/autocert_master_key
  chmod 0600 /opt/autocert/secrets/autocert_master_key
  echo "New 256-bit master KEK created at /opt/autocert/secrets/autocert_master_key."
fi

echo "[4/4] Done! The Linux VM is hardened and ready for AutoCert."
