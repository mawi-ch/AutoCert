import type { Messages } from "../../types";

const common: Messages["common"] = {
  active: "ACTIVE",
  selectActiveIssuingSub: "— Select Active Issuing Sub-CA —",
  revokeCertificate: "Revoke certificate?",
  revoke: "Revoke",
  liveTlsCheckCompleted: "Live TLS check for {probeHost}:{probePort} completed.",
  publicSslDns: "Public SSL / DNS",
  internalCa: "Internal CA",
  windowsAdGpo: "Windows AD / GPO",
  rolloutAgents: "Rollout & Agents",
  monitoringSso: "Monitoring & SSO",
  firewallMatrix: "Firewall Matrix",
  contact: "Contact:",
  status: "Status",
  name: "Name",
  commonName: "Common Name",
  validUntil: "Valid Until",
  action: "Action",
  enabled: "Enabled",
  delete: "Delete",
  ldapsHostPortE: "LDAPS host:port (e.g. dc01.company.local:636)",
  name2: "Name *",
  status2: "Status:",
  sessionExpired: "Session expired – please sign in again",
  requestFailed: "Request failed (HTTP {status})",
  downloadFailed: "Download failed (HTTP {status})",
  on: "ON",
  off: "OFF",
  confirm: "Confirm?",
};

export default common;
