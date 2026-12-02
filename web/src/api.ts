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

export interface UserAccountItem {
  id: string;
  username: string;
  email: string;
  tenant_id?: string;
  global_role?: string;
  tenant_role?: string;
  auth_source: string;
  totp_enabled: boolean;
  disabled: boolean;
  created_at: string;
}

export interface SchedulerStatusItem {
  enabled: boolean;
  running: boolean;
  interval_minutes: number;
  last_run_at?: string;
  next_run_at?: string;
  run_count: number;
  last_probes_count: number;
  last_renewed_count: number;
  last_crls_count: number;
  last_error?: string;
}

export interface SystemInfo {
  version: string;
  stage: string;
  db_encryption_enabled: boolean;
  postgres_connected: boolean;
  storage_backend?: string;
  is_superadmin: boolean;
  modules?: {
    public_acme_enabled: boolean;
    internal_pki_enabled: boolean;
    win_ca_enabled: boolean;
  };
  listeners: {
    admin_https: string;
    enroll_acme_mtls: string;
    crl_ocsp_http: string;
    win_ca_https?: string;
    agent_mtls?: string;
  };
}

export interface SystemSettingsItem {
  public_acme_enabled: boolean;
  internal_pki_enabled: boolean;
  win_ca_enabled: boolean;
  admin_listen_addr: string;
  enroll_listen_addr: string;
  crl_listen_addr: string;
  win_ca_listen_addr: string;
  agent_listen_addr?: string;
  admin_ip_allowlist_csv?: string;
  acme_ip_allowlist_csv?: string;
  win_ca_ip_allowlist_csv?: string;
  agent_ip_allowlist_csv?: string;
  crl_ip_allowlist_csv?: string;
  base_domain: string;
  public_crl_base_url: string;
  rate_limit_rps: number;
  bruteforce_max_attempts: number;
  bruteforce_lockout_minutes: number;
  backup_schedule_hours: number;
  backup_retention_days: number;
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
  agent_id?: string;
  assigned_cert_id?: string;
  last_deployed_at?: string;
  last_deploy_status?: string;
}

export interface TargetFieldSpec {
  key: string;
  label: string;
  input_type: "text" | "password" | "number" | "checkbox" | "textarea";
  required: boolean;
  default_val?: string | number | boolean;
  placeholder?: string;
  hint?: string;
}

export interface TargetTemplate {
  type: string;
  name: string;
  category: "appliance" | "webserver_cloud" | "agent_local";
  default_mode: "direct" | "site_relay" | "agent_local";
  supports_site_relay: boolean;
  description: string;
  config_fields: TargetFieldSpec[];
  credential_fields: TargetFieldSpec[];
}

export interface AgentItem {
  id: string;
  name: string;
  hostname: string;
  os_arch: string;
  version?: string;
  is_site_relay: boolean;
  mtls_cert_thumbprint?: string;
  status: string;
  last_seen_at?: string;
  created_at: string;
}

export interface MonitoredEndpointItem {
  id: string;
  name: string;
  host: string;
  port: number;
  protocol: string;
  sni?: string;
  expected_cert_id?: string;
  observed_thumbprint?: string;
  observed_not_after?: string;
  days_remaining: number;
  thumbprint_matches: boolean;
  chain_valid: boolean;
  health_state: string;
  last_checked_at?: string;
  last_error?: string;
}

export interface IncidentItem {
  id: string;
  dedup_key: string;
  severity: string;
  title: string;
  details: string;
  state: string;
  opened_at: string;
  resolved_at?: string;
}

export interface AlertChannelConfigItem {
  tenant_id: string;
  teams_webhook_url: string;
  ticket_hook_url: string;
  ticket_hmac_key?: string;
  smtp_host_port: string;
  smtp_from: string;
  smtp_to: string[];
  m365_enabled?: boolean;
  m365_tenant_id?: string;
  m365_client_id?: string;
  m365_client_secret?: string;
  m365_sender_upn?: string;
  m365_recipients?: string[];
}

export interface SSOProviderConfigItem {
  ad_enabled: boolean;
  ad_ldaps_host_port: string;
  ad_domain_suffix: string;
  ad_insecure_skip_tls: boolean;
  ad_default_tenant_id: string;
  ad_default_role: string;
  entra_enabled: boolean;
  entra_tenant_id: string;
  entra_client_id: string;
  entra_client_secret?: string;
  entra_redirect_url: string;
  entra_default_tenant_id: string;
  entra_default_role: string;
}

export interface DocChapter {
  id: string;
  title: string;
  content: string;
}

export interface SystemDocsResponse {
  version: string;
  changelog: string;
  chapters: DocChapter[];
}

export interface FirewallRule {
  id: string;
  direction: "inbound" | "outbound" | "site_relay";
  source: string;
  destination: string;
  port_proto: string;
  category: string;
  purpose: string;
  status: "active" | "disabled";
}

export interface FirewallMatrix {
  server_host: string;
  public_acme_enabled?: boolean;
  internal_pki_enabled?: boolean;
  win_ca_enabled: boolean;
  inbound_count: number;
  outbound_count: number;
  relay_count: number;
  agents_count?: number;
  rules: FirewallRule[];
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

// --- Sitzungs-Verlängerung (Sliding Session) ---------------------------------------------------
// Tokens sind kurzlebig (Idle-Timeout, serverseitig 30 min). Bei Aktivität wird das Token nach 10 min erneuert;
// ohne Aktivität läuft es ab. Die absolute Sitzungsgrenze (8 h) setzt der Server durch.
const REFRESH_AFTER_SECONDS = 600;
let refreshInFlight: Promise<void> | null = null;

function tokenIssuedAt(tok: string): number {
  try {
    const payload = tok.split(".")[0].replace(/-/g, "+").replace(/_/g, "/");
    return Number(JSON.parse(atob(payload)).iat) || 0;
  } catch {
    return 0;
  }
}

/** Übernimmt ein vom Server neu ausgestelltes Token (z. B. nach Passwort-/MFA-Änderung). */
export function adoptSessionToken(tok?: string) {
  if (tok) sessionStorage.setItem("autocert_token", tok);
}

async function refreshSessionIfDue(path: string): Promise<void> {
  if (path === "/api/v1/auth/login" || path === "/api/v1/auth/refresh" || path === "/api/v1/auth/logout") return;
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  const iat = tokenIssuedAt(tok);
  if (!tok || !iat || Date.now() / 1000 - iat < REFRESH_AFTER_SECONDS) return;
  if (!refreshInFlight) {
    refreshInFlight = (async () => {
      try {
        const res = await fetch("/api/v1/auth/refresh", {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}` },
        });
        if (res.ok) adoptSessionToken(((await res.json()) as { token?: string }).token);
      } catch {
        /* Netzwerkfehler: das bestehende Token bleibt bis zum Ablauf gültig */
      } finally {
        refreshInFlight = null;
      }
    })();
  }
  await refreshInFlight;
}

export async function apiRequest<T>(
  path: string,
  options: { method?: string; body?: unknown; token?: string; tenantId?: string } = {}
): Promise<T> {
  await refreshSessionIfDue(path);
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  // Das im sessionStorage gehaltene (ggf. erneuerte) Token hat Vorrang vor einem übergebenen, evtl. veralteten.
  const tok = sessionStorage.getItem("autocert_token") || options.token || "";
  const tid = options.tenantId ?? sessionStorage.getItem("autocert_tenant") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;

  const res = await fetch(path, {
    method: options.method ?? "GET",
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  // 401 bei Login und bei der Passwort-Bestätigung (Passwort ändern, MFA) heisst "falsches Passwort",
  // nicht "Sitzung abgelaufen" – dort darf die Sitzung nicht beendet werden.
  const isCredentialCheck =
    path === "/api/v1/auth/login" ||
    path === "/api/v1/auth/change-password" ||
    path === "/api/v1/auth/mfa/disable";
  if (res.status === 401 && !isCredentialCheck) {
    if (onUnauthorizedHandler) onUnauthorizedHandler();
    throw new Error(data.error || "Sitzung abgelaufen – bitte neu anmelden");
  }
  if (!res.ok) {
    throw new Error(data.error || `Anfrage fehlgeschlagen (HTTP ${res.status})`);
  }
  return data as T;
}

export async function downloadAuthorizedFile(path: string, filename: string): Promise<void> {
  const headers: Record<string, string> = {};
  const tok = sessionStorage.getItem("autocert_token") ?? "";
  const tid = sessionStorage.getItem("autocert_tenant") ?? "";
  if (tok) headers["Authorization"] = `Bearer ${tok}`;
  if (tid) headers["X-Tenant-ID"] = tid;
  const res = await fetch(path, { headers });
  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.error || `Download fehlgeschlagen (HTTP ${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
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
