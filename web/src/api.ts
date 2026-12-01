export interface Tenant {
  id: string;
  slug: string;
  name: string;
  contact_email: string;
  wrapped_dek?: { v: number; ct: string };
  agent_update_policy: string;
  active: boolean;
  created_at: string;
}

export interface UserMe {
  id: string;
  username: string;
  email: string;
  tenant_id?: string;
  global_role?: string;
  tenant_role?: string;
  auth_source: string;
  totp_enabled: boolean;
}

export interface SystemInfo {
  version: string;
  stage: string;
  db_encryption_enabled: boolean;
  postgres_connected: boolean;
  is_superadmin: boolean;
  listeners: {
    admin_https: string;
    enroll_acme_mtls: string;
    crl_ocsp_http: string;
  };
}

export interface CAItem {
  id: string;
  slug: string;
  common_name: string;
  ca_type: string;
  key_algorithm: string;
  status: string;
  cert_pem?: string;
  chain_pem?: string;
  csr_pem?: string;
  not_after?: string;
}

export interface CertItem {
  id: string;
  name: string;
  source_type?: string;
  common_name: string;
  san_dns?: string[];
  profile: string;
  serial_number: string;
  thumbprint_sha256: string;
  thumbprint_sha1?: string;
  status: string;
  not_before?: string;
  not_after: string;
  cert_pem?: string;
  chain_pem?: string;
  has_private_key?: boolean;
}

export interface EABTokenItem {
  id: string;
  issuing_ca_id: string;
  description: string;
  kid: string;
  allowed_domains: string[];
  allow_preauthorized: boolean;
  revoked: boolean;
  created_at: string;
}

export interface CRLPublisherItem {
  id: string;
  ca_id: string;
  name: string;
  publisher_type: string;
  last_published_at?: string;
  last_status?: string;
  enabled: boolean;
}

export interface TargetItem {
  id: string;
  name: string;
  connector_type: string;
  execution_mode: string;
  last_deploy_status?: string;
}

export interface AuditEntry {
  seq: number;
  occurred_at: string;
  actor: string;
  source_ip: string;
  action: string;
  resource_type: string;
  resource_id: string;
  entry_hash: string;
}

export interface MonitoringSummary {
  total_certificates: number;
  valid_certificates: number;
  expiring_warning: number;
  expiring_critical: number;
  revoked_count: number;
  min_days_remaining: number;
  open_incidents: number;
  unhealthy_targets: number;
}

export interface ProviderField {
  key: string;
  label: string;
  placeholder: string;
  secret: boolean;
  required: boolean;
}

export interface ProviderTemplate {
  code: string;
  name: string;
  region: "CH" | "DACH" | "GLOBAL";
  mode: "native_api" | "cname_guide";
  summary: string;
  panel_steps?: string[];
  fields: ProviderField[];
}

export interface DNSProviderItem {
  id: string;
  name: string;
  provider_code: string;
  challenge_alias_domain?: string;
  propagation_timeout_seconds: number;
  storage_mode: string;
  created_at: string;
}

export interface ACMEAccountItem {
  id: string;
  name: string;
  directory_url: string;
  email: string;
  eab_kid?: string;
  created_at: string;
}

export interface CNAMEDiagnostic {
  domain: string;
  acme_record_fqdn: string;
  expected_target_fqdn?: string;
  observed_cname?: string;
  observed_txt: string[];
  delegation_ready: boolean;
  message: string;
}

export function asArray<T>(val: T[] | null | undefined): T[] {
  return Array.isArray(val) ? val : [];
}

let onUnauthorizedHandler: (() => void) | null = null;

export function setOnUnauthorized(fn: () => void) {
  onUnauthorizedHandler = fn;
}

export async function apiRequest<T>(
  path: string,
  options: { method?: string; body?: unknown; token?: string; tenantId?: string } = {}
): Promise<T> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  const tok = options.token ?? sessionStorage.getItem("autocert_token") ?? "";
  const tid = options.tenantId ?? sessionStorage.getItem("autocert_tenant") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;

  const res = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/api/v1/auth/login") {
    if (onUnauthorizedHandler) onUnauthorizedHandler();
    throw new Error(data.error || "Sitzung abgelaufen – bitte neu anmelden");
  }
  if (!res.ok) {
    throw new Error(data.error || `Anfrage fehlgeschlagen (HTTP ${res.status})`);
  }
  return data as T;
}

export function previewSlug(raw: string): string {
  return raw
    .toLowerCase()
    .trim()
    .replace(/ä/g, "ae")
    .replace(/ö/g, "oe")
    .replace(/ü/g, "ue")
    .replace(/ß/g, "ss")
    .replace(/[\s_]+/g, "-")
    .replace(/[^a-z0-9-]/g, "")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
}
