import type { Messages } from "../../types";

const tenants: Messages["tenants"] = {
  tenantCreatedSuccessfully: "Tenant “{name}” ({slug}) created successfully!",
  createNewTenant: "Create New Tenant",
  eachTenantReceivesDedicated: "Each tenant receives a dedicated 256-bit Data Encryption Key (DEK) and is isolated via PostgreSQL Row-Level Security.",
  companyTenantName: "Company / Tenant Name *",
  eGExampleTech: "e.g. Example Tech Inc.",
  technicalSlugUrlIdentifier: "Technical slug (URL identifier) *",
  contactEMail: "Contact e-mail *",
  createTenantPostgresql: "Create Tenant in PostgreSQL",
  activeTenants: "Active Tenants",
  dekStorage: "· DEK storage:",
  selected: "Selected",
  select: "Select",
};

export default tenants;
