import type { Messages } from "../../types";

const dashboard: Messages["dashboard"] = {
  activeTenant: "Active Tenant:",
  newTenant: "New Tenant",
  createCaCertificate: "Create CA / Certificate",
  validCertificates: "Valid Certificates",
  expiringWarning21d: "Expiring Warning (≤21d)",
  criticalMismatch: "Critical / Mismatch",
  internalCasSubCas: "Internal CAs & Sub-CAs",
  adminWebguiCliRest: "Admin WebGUI & CLI REST API",
  windowsCaAdGpo: "Windows CA / AD GPO (Modular)",
  readOnlyRfc5280: "Read-Only RFC-5280 CRL & OCSP",
  recentAuditEventsSha: "Recent Audit Events (SHA-256 Chained)",
  entriesSelectedContextYet: "No entries in the selected context yet.",
  by: "by",
  systemOverview: "System overview",
  listenerIsolation: "Listener isolation",
  acmeServer: "Internal ACME server (RFC 8555)",
  agentMtls: "Agent & site relay (mTLS)",
  moduleOff: "Module off",
  listenerActive: "active",
  firstSteps: "Getting started",
  firstStepsHint: "These steps set up AutoCert for this tenant.",
  stepsDone: "{done} of {total} done",
  stepCa: "Set up the internal CA (root and issuing sub-CA)",
  stepCert: "Issue the first certificate",
  stepTarget: "Connect a target or agent",
  stepMfa: "Enable two-factor sign-in (TOTP)",
  stepOpen: "Open",
};

export default dashboard;
