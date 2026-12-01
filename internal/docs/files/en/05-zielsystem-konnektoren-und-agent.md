# Target Connectors, Windows/Linux Agent & Site-Relay

## 1. Deployment Models

1. **`direct` (Agentless Push):** AutoCert pushes certificates directly via HTTPS REST API or SSH.
2. **`site_relay` (Remote Customer LAN without VPN or Inbound Ports):** A single `autocert-agent` inside the customer network polls **outbound-only** to port `:8444` (HTTPS/mTLS) and executes local LAN deployments (FortiGate, FortiMail, FortiPAM, Citrix NetScaler, NGINX/Apache) and AD CRL updates.
3. **`agent_local` (Tier-0/Tier-1 Protection):** Runs locally on Windows Domain Controllers, Exchange, NPS, RDS, IIS, or Linux servers. **Zero Domain Admin credentials are stored on the AutoCert server.**

---

## 2. Supported Connectors (14 Guided Templates)

- **Firewalls & ADC:** Fortinet FortiGate (REST API v2), FortiMail, FortiPAM, Citrix NetScaler / ADC (NITRO API).
- **Web & Cloud:** NGINX (SSH with `nginx -t` & auto-rollback), Apache HTTPD (SSH), Windows WinRM JEA, Azure Key Vault / Signed Webhook.
- **Windows / Linux Agent:** Windows DC (LDAPS + `RootDSE` reload), Microsoft Exchange (`Enable-ExchangeCertificate`), Windows NPS (RADIUS 802.1X), Microsoft RDS (3389 & Gateway), Microsoft IIS (SNI binding), Linux local services.
