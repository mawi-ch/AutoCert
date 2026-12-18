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
  recovery_codes_left?: number;
  restriction?: "password_change" | "mfa_setup" | "";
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
  restart_required?: boolean;
  base_domain?: string;
  stage: string;
  db_encryption_enabled: boolean;
  storage_backend?: string;
  is_superadmin: boolean;
  modules?: {
    public_acme_enabled: boolean;
    internal_pki_enabled: boolean;
    win_ca_enabled: boolean;
  };
  listeners: {
    admin_https: string;
    enroll_acme: string;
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
  revoke_replaced_after_days?: number;
  hsts_include_subdomains?: boolean;
  acme_dns_resolver?: string;
  dns_zone_servers?: { zone: string; server: string }[];
}

export interface CAItem {
  id: string;
  tenant_id?: string;
  parent_ca_id?: string;
  slug: string;
  common_name: string;
  ca_type: string;
  key_algorithm: string;
  status: string;
  cert_pem?: string;
  chain_pem?: string;
  csr_pem?: string;
  not_after?: string;
  purpose?: string;
  max_leaf_validity_days?: number;
  name_constraints_dns?: string[];
  name_constraints_excluded_dns?: string[];
  name_constraints_ips?: string[];
  name_constraints_excluded_ips?: string[];
  name_constraints_emails?: string[];
  revoked_at?: string;
  revocation_reason?: number;
  custom_crl_urls?: string[];
  custom_ocsp_urls?: string[];
  custom_aia_urls?: string[];
  acme_open_access?: ACMEOpenAccess | null;
  ocsp_responder_not_after?: string;
}

export interface CertItem {
  id: string;
  name: string;
  source_type?: string;
  issuing_ca_id?: string;
  acme_account_id?: string;
  fallback_acme_account_id?: string;
  dns_provider_id?: string;
  acme_profile?: string;
  common_name: string;
  san_dns?: string[];
  san_ips?: string[];
  san_emails?: string[];
  key_algorithm?: string;
  renew_before_days?: number;
  replaces_cert_id?: string;
  profile: string;
  serial_number: string;
  thumbprint_sha256: string;
  thumbprint_sha1?: string;
  status: string;
  not_before?: string;
  not_after: string;
  revoked_at?: string;
  revocation_reason?: number;
  cert_pem?: string;
  chain_pem?: string;
  has_private_key?: boolean;
  owner?: string;
  notes?: string;
  renewable?: boolean;
  renewed_by_id?: string;
  revoke_at?: string;
  ari_window_start?: string;
  ari_window_end?: string;
  ari_explanation_url?: string;
  renewal_fail_count?: number;
  next_renewal_attempt_at?: string;
  next_renewal_at?: string;
  last_error?: string;
  managed_by?: string;
}

export interface EABTokenItem {
  id: string;
  issuing_ca_id: string;
  dns_provider_id?: string;
  acme_account_id?: string;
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
  /** "ok", "error" or "queued_for_agent:<job>"; last_message says what happened, in the UI language. */
  last_status?: string;
  last_message?: string;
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
  /** "ok", "error" or "queued_for_agent:<job>"; last_deploy_message says what happened, in the UI language. */
  last_deploy_status?: string;
  last_deploy_message?: string;
  deployed_cert_id?: string;
  deploy_fail_count?: number;
  config_json?: Record<string, string | number | boolean>;
}

export interface TargetFieldSpec {
  key: string;
  label: string;
  input_type: "text" | "password" | "number" | "checkbox" | "textarea" | "select";
  required: boolean;
  default_val?: string | number | boolean;
  placeholder?: string;
  hint?: string;
  options?: { value: string; label: string }[];
}

export interface TargetTemplate {
  type: string;
  name: string;
  category: "appliance" | "webserver_cloud" | "agent_local";
  group?: string;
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
  mtls_not_after?: string;
  jobs?: { open: number; failed: number };
  outdated?: boolean;
  /** An update to the server version can start now; otherwise update_hint says why not. */
  updatable?: boolean;
  update_hint?: string;
  update_error?: string;
  container?: boolean;
  update?: { version: string; state: "pending" | "failed"; at: string };
  created_at: string;
}

/** Signed agent release of the server version (superadmin). */
export interface AgentReleaseStatus {
  version: string;
  ready: boolean;
  os_arch: string[] | null;
  key_configured: boolean;
  source: string;
  release_url: string;
}

/** Agent update policy of the selected tenant. */
export interface AgentUpdateSettings {
  policy: "manual" | "window";
  window_start: string;
  window_hours: number;
  server_version: string;
  release_ready: boolean;
  server_time: string;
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
  hostname_valid?: boolean;
  tls_version?: string;
  cipher_suite?: string;
  key_exchange?: string;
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
  status: "active" | "disabled" | "restart_pending";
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
  agents_offline?: number;
}

export interface ProviderField {
  key: string;
  label: string;
  placeholder: string;
  type?: string;
  default?: string;
  hint?: string;
  secret: boolean;
  required: boolean;
}

export interface ProviderTemplate {
  code: string;
  name: string;
  region: "CH" | "DACH" | "GLOBAL" | "OTHER";
  module?: boolean;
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
  allowed_domains?: string[];
  propagation_timeout_seconds: number;
  storage_mode: string;
  acme_account_id?: string;
  acme_open_access?: ACMEOpenAccess | null;
  created_at: string;
}

export interface ACMEAccountItem {
  id: string;
  name: string;
  directory_url: string;
  email: string;
  eab_kid?: string;
  preferred_chain?: string;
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


/** ACME without EAB: only from these networks and only for these domains. null/missing = EAB required. */
export interface ACMEOpenAccess {
  allowed_domains: string[];
  allowed_cidrs: string[];
}

export interface AppLogEntry {
  seq: number;
  timestamp: string;
  level: "info" | "warn" | "error";
  component: string;
  message: string;
}

export interface AppLogResponse {
  entries: AppLogEntry[];
  components: string[];
  total: number;
}
