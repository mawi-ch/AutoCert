import { useSyncExternalStore } from "react";

/**
 * Spiegel der serverseitigen Berechtigungsmatrix (internal/auth/providers.go, SessionClaims.HasPermission).
 * Dient ausschliesslich der Darstellung (Buttons ausblenden statt 403 provozieren) – die Durchsetzung
 * erfolgt immer im Backend.
 */
export type Perm =
  | "read_tenant"
  | "manage_users"
  | "manage_pki"
  | "issue_cert"
  | "revoke_cert"
  | "deploy_target"
  | "verify_audit"
  | "export_key"
  | "probe";

export interface SessionRoles {
  global_role?: string;
  tenant_role?: string;
}

const TENANT_ROLES: Record<string, Perm[]> = {
  TenantAdmin: ["read_tenant", "manage_users", "manage_pki", "issue_cert", "revoke_cert", "deploy_target", "verify_audit", "export_key", "probe"],
  PKIOperator: ["read_tenant", "manage_pki", "issue_cert", "revoke_cert", "export_key", "probe"],
  // Darf ausrollen, den Schlüssel aber nicht herunterladen.
  DeployOperator: ["read_tenant", "issue_cert", "deploy_target", "probe"],
  TenantAuditor: ["read_tenant", "verify_audit"],
};

export function canPerm(roles: SessionRoles | null | undefined, perm: Perm): boolean {
  if (!roles) return false;
  if (roles.global_role === "GlobalSuperAdmin") return true;
  if (roles.global_role === "GlobalAuditor") return perm === "read_tenant" || perm === "verify_audit";
  return (TENANT_ROLES[roles.tenant_role ?? ""] ?? []).includes(perm);
}

// Kleiner externer Store, damit alle Views die Rollen ohne zusätzliche Props lesen können.
let current: SessionRoles | null = null;
const listeners = new Set<() => void>();

export function setSessionRoles(roles: SessionRoles | null) {
  current = roles ? { global_role: roles.global_role, tenant_role: roles.tenant_role } : null;
  listeners.forEach((l) => l());
}

function subscribe(cb: () => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

/** Liefert eine Prüffunktion `can("revoke_cert")`, die bei Rollenwechsel neu rendert. */
export function useCan(): (perm: Perm) => boolean {
  const roles = useSyncExternalStore(subscribe, () => current);
  return (perm: Perm) => canPerm(roles, perm);
}
