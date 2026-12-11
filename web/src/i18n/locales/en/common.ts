import type { Messages } from "../../types";

const common: Messages["common"] = {
  passwordRepeat: "Repeat password",
  passwordMismatch: "The passwords do not match.",
  showPassword: "Show password",
  hidePassword: "Hide password",
  active: "Active",
  selectActiveIssuingSub: "— Select an active issuing sub-CA —",
  revokeCertificate: "Revoke certificate?",
  revoke: "Revoke",
  liveTlsCheckCompleted:
    "Live TLS check for {probeHost}:{probePort} completed.",
  publicSslDns: "Public certificates",
  internalCa: "Internal CA",
  windowsAdGpo: "Windows AD / GPO",
  rolloutAgents: "Distribution",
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
  on: "On",
  off: "Off",
  confirm: "Confirm?",
  algHintP256:
    "Modern default, fast. Supported from Windows 7 / Server 2008 R2, macOS/iOS, Android and current browsers. May fail on older appliances, printers, IP phones, IoT, old Java versions, VMware ESXi/vCenter and older RADIUS/802.1X clients – use RSA there.",
  algHintP384:
    "Like P-256 but less widespread and slightly slower; mainly useful for CAs.",
  algHintEd25519:
    "Very fast and modern, ideal for Linux/SSH/TLS 1.3 environments. Older Windows/Java clients and Microsoft services (AD, Exchange, NPS) may not support Ed25519.",
  algHintRsa2048:
    "Widest compatibility. Recommended for appliances, ESXi, printers and older systems.",
  algHintRsa4096:
    "Compatible but slower. Some embedded devices only support up to 2048 bits; useful for long-lived root CAs.",
  algHintProfileRsa:
    "For domain controllers, NPS/RADIUS and Exchange, RSA (2048 or larger) is the safe choice; not all clients support ECDSA there.",
  algHintChain:
    "Clients must understand the algorithm of every certificate in the chain. For the widest compatibility build the whole chain with RSA.",
  domainPatternHelp:
    "Patterns: exact name (www.example.com), *.example.com for all subdomains (not example.com itself), nas*.example.com with a wildcard in the first label only, * for everything. Separate several with commas.",
  stPending: "Pending",
  stIssued: "Issued",
  stExpiringSoon: "Expiring soon",
  stExpired: "Expired",
  stRevoked: "Revoked",
  stRenewed: "Replaced",
  stError: "Error",
  stActive: "Active",
  stPendingCsr: "Waiting for CSR",
  stLockedOffline: "Locked offline",
  caRoot: "Root CA",
  caIssuingSub: "Issuing sub-CA",
  caExternalSub: "Sub-CA (signed externally)",
  expiredShort: "expired",
  daysLeft: "{days} days left",
  stHealthy: "Healthy",
  stWarning: "Warning",
  stCritical: "Critical",
  stUnreachable: "Unreachable",
  stUnknown: "Unknown",
  copied: "Copied",
  loading: "Loading …",
  unexpectedErrorTitle: "Unexpected UI error",
  unexpectedErrorHint: "A rendering error occurred. You can safely reload the page.",
  reloadPage: "Reload page",
};

export default common;
