import { useEffect, useState } from "react";
import {
  AlertChannelConfigItem,
  CertItem,
  IncidentItem,
  MonitoredEndpointItem,
  SSOProviderConfigItem,
  Tenant,
  apiRequest,
  asArray,
  isAbortError,
} from "../../api";

export interface Props {
  tenantId: string;
  isSuperAdmin: boolean;
  tenants: Tenant[];
  certs: CertItem[];
  onRefresh: () => Promise<void>;
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function useMonitoringState(props: Props) {
  const { tenantId, isSuperAdmin, tenants, certs, onRefresh, onFirewallChange, pushToast } = props;
  const [busy, setBusy] = useState(false);
  const [endpoints, setEndpoints] = useState<MonitoredEndpointItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  // alert channels
  const [teamsUrl, setTeamsUrl] = useState("");
  const [ticketUrl, setTicketUrl] = useState("");
  const [ticketKey, setTicketKey] = useState("");
  const [smtpHost, setSmtpHost] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTo, setSmtpTo] = useState("");
  const [m365Enabled, setM365Enabled] = useState(false);
  const [m365TenantId, setM365TenantId] = useState("");
  const [m365ClientId, setM365ClientId] = useState("");
  const [m365ClientSecret, setM365ClientSecret] = useState("");
  const [m365SenderUpn, setM365SenderUpn] = useState("");
  const [m365Recipients, setM365Recipients] = useState("");
  // SSO (AD LDAPS & Entra ID)
  const [sso, setSso] = useState<SSOProviderConfigItem>({
    ad_enabled: false,
    ad_ldaps_host_port: "",
    ad_domain_suffix: "",
    ad_insecure_skip_tls: false,
    ad_default_tenant_id: "",
    ad_default_role: "TenantAuditor",
    entra_enabled: false,
    entra_tenant_id: "",
    entra_client_id: "",
    entra_client_secret: "",
    entra_redirect_url: "",
    entra_default_tenant_id: "",
    entra_default_role: "TenantAuditor",
  });
  async function loadAll(signal?: AbortSignal) {
    if (!tenantId) return;
    try {
      const [epList, incList, alertCfg] = await Promise.all([
        apiRequest<MonitoredEndpointItem[]>("/api/v1/monitoring/endpoints", { signal }),
        apiRequest<IncidentItem[]>("/api/v1/monitoring/incidents", { signal }),
        apiRequest<AlertChannelConfigItem>("/api/v1/monitoring/alerts/config", { signal }),
      ]);
      if (signal?.aborted) return;
      setEndpoints(asArray(epList));
      setIncidents(asArray(incList));
      if (alertCfg) {
        setTeamsUrl(alertCfg.teams_webhook_url || "");
        setTicketUrl(alertCfg.ticket_hook_url || "");
        setTicketKey(alertCfg.ticket_hmac_key || "");
        setSmtpHost(alertCfg.smtp_host_port || "");
        setSmtpFrom(alertCfg.smtp_from || "");
        setSmtpTo(asArray(alertCfg.smtp_to).join(", "));
        setM365Enabled(Boolean(alertCfg.m365_enabled));
        setM365TenantId(alertCfg.m365_tenant_id || "");
        setM365ClientId(alertCfg.m365_client_id || "");
        setM365ClientSecret(alertCfg.m365_client_secret || "");
        setM365SenderUpn(alertCfg.m365_sender_upn || "");
        setM365Recipients(asArray(alertCfg.m365_recipients).join(", "));
      }
      if (isSuperAdmin) {
        const ssoCfg = await apiRequest<SSOProviderConfigItem>("/api/v1/auth/sso/config", { signal });
        if (!signal?.aborted && ssoCfg) setSso(ssoCfg);
      }
    } catch (err) {
      if (!isAbortError(err)) pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    const ac = new AbortController();
    void loadAll(ac.signal);
    return () => ac.abort();
  }, [tenantId, isSuperAdmin]);
  return {
    isSuperAdmin,
    tenants,
    certs,
    onRefresh,
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
    endpoints,
    incidents,
    teamsUrl,
    setTeamsUrl,
    ticketUrl,
    setTicketUrl,
    ticketKey,
    setTicketKey,
    smtpHost,
    setSmtpHost,
    smtpFrom,
    setSmtpFrom,
    smtpTo,
    setSmtpTo,
    m365Enabled,
    setM365Enabled,
    m365TenantId,
    setM365TenantId,
    m365ClientId,
    setM365ClientId,
    m365ClientSecret,
    setM365ClientSecret,
    m365SenderUpn,
    setM365SenderUpn,
    m365Recipients,
    setM365Recipients,
    sso,
    setSso,
    loadAll,
  };
}

export type MonitoringState = ReturnType<typeof useMonitoringState>;
