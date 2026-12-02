import type { Messages } from "../../types";

const dashboard: Messages["dashboard"] = {
  activeTenant: "Active Tenant:",
  newTenant: "New Tenant",
  createCaCertificate: "Create CA / Certificate",
  validCertificates: "Valid Certificates",
  expiringWarning21d: "Expiring Warning (≤21d)",
  criticalMismatch: "Critical / Mismatch",
  internalCasSubCas: "Internal CAs & Sub-CAs",
  physical4PortListener: "Physical 4-Port Listener Isolation",
  adminWebguiCliRest: "Admin WebGUI & CLI REST API",
  internalRfc8555Acme: "Internal RFC-8555 ACME & Agent mTLS",
  windowsCaAdGpo: "Windows CA / AD GPO (Modular)",
  readOnlyRfc5280: "Read-Only RFC-5280 CRL & OCSP",
  recentAuditEventsSha: "Recent Audit Events (SHA-256 Chained)",
  entriesSelectedContextYet: "No entries in the selected context yet.",
  by: "by",
  systemOverview: "System overview",
};

export default dashboard;
