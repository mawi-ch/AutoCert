export interface StepInfo {
  action: string;
  name: string;
  method: string;
  path: string;
  auth?: string;
  auth_host?: string;
  headers?: string[];
  has_body: boolean;
  uses: string[];
}

export type ModuleKind = "target" | "dns";
export type ModuleStatus = "inactive" | "active" | "update_pending";

export interface ModuleItem {
  id: string;
  kind: ModuleKind;
  version: string;
  name: string;
  publisher: string;
  vendor?: string;
  category: string;
  description: string;
  readme?: string;
  sha256: string;
  signed: boolean;
  signed_by?: string;
  status: ModuleStatus;
  active_version?: string;
  needs_private_key: boolean;
  base_url?: string;
  fields: string[] | null;
  steps: StepInfo[] | null;
  usage: number;
  source: string;
  installed_by: string;
  installed_at: string;
}

export interface TrustedKey {
  id: string;
  name: string;
  public_key_hex: string;
  added_by: string;
  added_at: string;
  builtin?: boolean;
}

export interface CatalogEntry {
  id: string;
  kind: ModuleKind;
  category: string;
  vendor?: string;
  name: string;
  version: string;
  description: string;
  needs_private_key?: boolean;
  installed_version?: string;
  status: "not_installed" | "installed" | "update_available";
}

export interface CatalogResponse {
  url: string;
  default_url: string;
  source: "remote" | "bundled";
  error?: string;
  modules: CatalogEntry[];
}

/** Compares dotted version numbers; true if a is higher than b. */
export function newerVersion(a: string, b: string): boolean {
  const pa = a.split(".");
  const pb = b.split(".");
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? "";
    const y = pb[i] ?? "";
    if (x === y) continue;
    const nx = Number(x);
    const ny = Number(y);
    if (x !== "" && y !== "" && !Number.isNaN(nx) && !Number.isNaN(ny)) return nx > ny;
    return x > y;
  }
  return false;
}
