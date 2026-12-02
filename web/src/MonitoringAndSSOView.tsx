import React, { useEffect, useState } from "react";
import {
  Activity,
  Bell,
  CheckCircle2,
  KeyRound,
  Plus,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
} from "lucide-react";
import { SubTabBar } from "./SubTabBar";
import {
  AlertChannelConfigItem,
  CertItem,
  IncidentItem,
  MonitoredEndpointItem,
  SSOProviderConfigItem,
  Tenant,
  apiRequest,
  asArray,
} from "./api";
import { Lang, tr } from "./i18n";
import { useConfirm } from "./ConfirmDialog";
import { useCan } from "./permissions";

interface Props {
  tenantId: string;
  lang?: Lang;
  isSuperAdmin: boolean;
  tenants: Tenant[];
  certs: CertItem[];
  onRefresh: () => Promise<void>;
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function MonitoringAndSSOView({
  tenantId,
  lang = "de",
  isSuperAdmin,
  tenants,
  certs,
  onRefresh,
  onFirewallChange,
  pushToast,
}: Props) {
  const confirm = useConfirm();
  const can = useCan();
  const [subTab, setSubTab] = useState<"endpoints" | "alerts" | "sso">("endpoints");
  const [busy, setBusy] = useState(false);

  const [endpoints, setEndpoints] = useState<MonitoredEndpointItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);

  // Endpunkt-Formular
  const [epName, setEpName] = useState("");
  const [epHost, setEpHost] = useState("");
  const [epPort, setEpPort] = useState(443);
  const [epProto, setEpProto] = useState("https");
  const [epExpectedCert, setEpExpectedCert] = useState("");

  // Alarmkanäle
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
  const [adTestUser, setAdTestUser] = useState("");
  const [adTestPass, setAdTestPass] = useState("");

  async function loadAll() {
    try {
      const [epList, incList, alertCfg] = await Promise.all([
        apiRequest<MonitoredEndpointItem[]>("/api/v1/monitoring/endpoints"),
        apiRequest<IncidentItem[]>("/api/v1/monitoring/incidents"),
        apiRequest<AlertChannelConfigItem>("/api/v1/monitoring/alerts/config"),
      ]);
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
        const ssoCfg = await apiRequest<SSOProviderConfigItem>("/api/v1/auth/sso/config");
        if (ssoCfg) setSso(ssoCfg);
      }
    } catch {
      // Initialer Render
    }
  }

  useEffect(() => {
    void loadAll();
  }, [tenantId, isSuperAdmin]);

  async function handleAddEndpoint(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/monitoring/endpoints", {
        method: "POST",
        body: {
          name: epName,
          host: epHost,
          port: Number(epPort) || 443,
          protocol: epProto,
          expected_cert_id: epExpectedCert,
        },
      });
      setEpName("");
      setEpHost("");
      pushToast("ok", "Überwachungsendpunkt gespeichert und live geprüft.");
      onFirewallChange?.(`TLS-Endpunkt ${epHost}:${epPort}`);
      await loadAll();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCheckEndpoint(id: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/monitoring/endpoints/${id}/check`, { method: "POST" });
      pushToast("ok", "Endpunkt erfolgreich neu geprüft.");
      await loadAll();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteEndpoint(id: string) {
    const name = endpoints.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: tr(lang, "Überwachung löschen?", "Delete monitored endpoint?"),
      message: tr(
        lang,
        `„${name}“ wird nicht mehr überwacht; offene Alarme dazu werden nicht mehr aktualisiert.`,
        `"${name}" will no longer be monitored; open alerts for it will not be updated anymore.`
      ),
      confirmLabel: tr(lang, "Löschen", "Delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/monitoring/endpoints/${id}`, { method: "DELETE" });
      pushToast("ok", "Überwachungsendpunkt entfernt.");
      await loadAll();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleResolveIncident(id: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/monitoring/incidents/${id}/resolve`, { method: "POST" });
      pushToast("ok", "Incident geschlossen.");
      await loadAll();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveAlerts(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/monitoring/alerts/config", {
        method: "PUT",
        body: {
          teams_webhook_url: teamsUrl,
          ticket_hook_url: ticketUrl,
          ticket_hmac_key: ticketKey,
          smtp_host_port: smtpHost,
          smtp_from: smtpFrom,
          smtp_to: smtpTo
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          m365_enabled: m365Enabled,
          m365_tenant_id: m365TenantId,
          m365_client_id: m365ClientId,
          m365_client_secret: m365ClientSecret,
          m365_sender_upn: m365SenderUpn,
          m365_recipients: m365Recipients
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      });
      pushToast("ok", tr(lang, "Alarmkanäle dauerhaft gespeichert.", "Alert channels saved."));
      onFirewallChange?.(tr(lang, "Alarmkanäle (Teams/PSA/SMTP/M365)", "Alert Channels (Teams/PSA/SMTP/M365)"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTestAlert() {
    setBusy(true);
    try {
      await apiRequest("/api/v1/monitoring/alerts/test", { method: "POST" });
      pushToast("ok", "Test-Alarm an alle konfigurierten Kanäle gesendet.");
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveSSO(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/auth/sso/config", {
        method: "PUT",
        body: sso,
      });
      pushToast("ok", "AD LDAPS & Entra ID Konfiguration gespeichert.");
      onFirewallChange?.("Identity SSO (AD LDAPS / Entra ID)");
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTestAD() {
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string }>("/api/v1/auth/sso/test-ad", {
        method: "POST",
        body: {
          ldaps_host_port: sso.ad_ldaps_host_port,
          username: adTestUser,
          password: adTestPass,
          insecure_skip_tls: sso.ad_insecure_skip_tls,
        },
      });
      pushToast("ok", res.message || "AD LDAPS Verbindung erfolgreich.");
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function healthBadge(state: string) {
    switch (state) {
      case "healthy":
        return "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
      case "warning":
        return "bg-amber-500/20 text-amber-800 dark:text-amber-200";
      default:
        return "bg-rose-500/15 text-rose-700 dark:text-rose-300";
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold">{tr(lang, "Monitoring, Alerting & SSO", "Monitoring, Alerting & SSO")}</h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {tr(
              lang,
              "Live-TLS-Prüfung, Incident-Alarmierung sowie Active Directory / Entra ID Anbindung.",
              "Live TLS checks, incident alerting, and Active Directory / Entra ID integration."
            )}
          </p>
        </div>
        <SubTabBar
          activeId={subTab}
          onChange={setSubTab}
          tabs={[
            {
              id: "endpoints",
              label: tr(lang, "Live-Endpunkte & Incidents", "Live Endpoints & Incidents"),
              count: endpoints.length,
              icon: <Activity className="w-3.5 h-3.5" />,
            },
            {
              id: "alerts",
              label: tr(lang, "Alarmkanäle (Teams / PSA / SMTP)", "Alert Channels (Teams / PSA / SMTP)"),
              icon: <Bell className="w-3.5 h-3.5" />,
            },
            {
              id: "sso",
              label: tr(lang, "Active Directory (LDAPS) & Entra ID", "Active Directory (LDAPS) & Entra ID"),
              icon: <KeyRound className="w-3.5 h-3.5" />,
              hidden: !isSuperAdmin,
            },
          ]}
        />
      </div>

      {/* ==================== 1. DAUERHAFTE ENDPUNKTE & INCIDENTS ==================== */}
      {subTab === "endpoints" && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
              <h3 className="text-base font-bold flex items-center gap-2">
                <Plus className="w-4 h-4 text-sky-500" /> {tr(lang, "TLS-Endpunkt dauerhaft überwachen", "Monitor TLS Endpoint Continuously")}
              </h3>
              <form onSubmit={handleAddEndpoint} className="space-y-3">
                <input
                  value={epName}
                  onChange={(e) => setEpName(e.target.value)}
                  placeholder={tr(lang, "Bezeichnung (z. B. Exchange OWA Extern)", "Name (e.g. Exchange OWA External)")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
                <div className="grid grid-cols-3 gap-2">
                  <input
                    value={epHost}
                    onChange={(e) => setEpHost(e.target.value)}
                    required
                    placeholder="mail.example.com"
                    className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                  <input
                    type="number"
                    value={epPort}
                    onChange={(e) => setEpPort(Number(e.target.value))}
                    required
                    className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <select
                  value={epProto}
                  onChange={(e) => setEpProto(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="https">HTTPS (443, 8443, 10443)</option>
                  <option value="ldaps">Active Directory LDAPS (636)</option>
                  <option value="smtp_starttls">SMTP + STARTTLS (25 / 587)</option>
                  <option value="imaps">IMAPS (993)</option>
                  <option value="rdp_tls">Microsoft RDP TLS (3389)</option>
                </select>
                <select
                  value={epExpectedCert}
                  onChange={(e) => setEpExpectedCert(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">— Optional: Erwartetes Zertifikat prüfen —</option>
                  {certs.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.common_name})
                    </option>
                  ))}
                </select>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                >
                  Endpunkt anlegen &amp; jetzt prüfen
                </button>
              </form>

              <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
                <div className="font-semibold">PRTG &amp; Prometheus Endpunkte:</div>
                <div className="font-mono text-sky-600 dark:text-sky-400">
                  GET /api/v1/monitoring/summary (PRTG REST Custom v2)
                </div>
                <div className="font-mono text-sky-600 dark:text-sky-400">
                  GET /api/v1/metrics (Prometheus / Checkmk)
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-bold mb-3">Überwachte TLS-Endpunkte ({endpoints.length})</h3>
              {endpoints.length === 0 ? (
                <p className="text-sm text-slate-500">Noch keine dauerhaften Endpunkte hinterlegt.</p>
              ) : (
                <div className="space-y-3">
                  {endpoints.map((ep) => (
                    <div
                      key={ep.id}
                      className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3"
                    >
                      <div>
                        <div className="font-semibold text-sm flex items-center gap-2">
                          {ep.name}
                          <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${healthBadge(ep.health_state)}`}>
                            {ep.health_state}
                          </span>
                        </div>
                        <div className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5">
                          {ep.protocol}://{ep.host}:{ep.port} · Restlaufzeit: {ep.days_remaining} Tage
                        </div>
                        {ep.last_error && (
                          <div className="text-xs text-rose-600 dark:text-rose-400 mt-1">{ep.last_error}</div>
                        )}
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleCheckEndpoint(ep.id)}
                          disabled={busy}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                        >
                          <RefreshCw className="w-3.5 h-3.5" /> Prüfen
                        </button>
                        {can("manage_pki") && (
                        <button
                          onClick={() => handleDeleteEndpoint(ep.id)}
                          disabled={busy}
                          className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
)}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Incidents */}
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-500" /> Incidents &amp; Alarm-Historie ({incidents.length})
            </h3>
            {incidents.length === 0 ? (
              <p className="text-sm text-slate-500">Keine Incidents vorhanden – alle überwachten Zertifikate sind gesund.</p>
            ) : (
              <div className="space-y-2.5">
                {incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                  >
                    <div>
                      <div className="text-sm font-semibold flex items-center gap-2">
                        {inc.title}
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] ${
                            inc.state === "resolved"
                              ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                              : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          }`}
                        >
                          {inc.state}
                        </span>
                      </div>
                      <div className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">{inc.details}</div>
                    </div>
                    {inc.state !== "resolved" && (
                      <button
                        onClick={() => handleResolveIncident(inc.id)}
                        disabled={busy}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" /> Schliessen
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* ==================== 2. ALARMKANÄLE ==================== */}
      {subTab === "alerts" && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-3xl space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold">{tr(lang, "Mandanten-Alarmkanäle (Dedupliziert & Auto-Resolve)", "Tenant Alert Channels (Deduplicated & Auto-Resolve)")}</h3>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                {tr(
                  lang,
                  "Bei Ablaufwarnungen oder nicht erreichbaren Endpunkten sendet AutoCert genau ein Event und schliesst es bei Selbstheilung automatisch.",
                  "On expiry warnings or unreachable endpoints, AutoCert sends exactly one event and resolves it automatically upon recovery."
                )}
              </p>
            </div>
            <button
              type="button"
              onClick={handleTestAlert}
              disabled={busy}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
            >
              <Send className="w-3.5 h-3.5" /> {tr(lang, "Test-Alarm senden", "Send Test Alert")}
            </button>
          </div>

          <form onSubmit={handleSaveAlerts} className="space-y-4">
            <div>
              <label className="block text-xs font-medium mb-1">Microsoft Teams Workflow / Adaptive Card Webhook URL</label>
              <input
                value={teamsUrl}
                onChange={(e) => setTeamsUrl(e.target.value)}
                placeholder="https://prod-xx.westeurope.logic.azure.com/workflows/..."
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">PSA / Ticketsystem Webhook URL</label>
                <input
                  value={ticketUrl}
                  onChange={(e) => setTicketUrl(e.target.value)}
                  placeholder="https://psa.firma.ch/api/autocert-webhook"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">Webhook HMAC-SHA256 Secret</label>
                <input
                  type="password"
                  value={ticketKey}
                  onChange={(e) => setTicketKey(e.target.value)}
                  placeholder="Signatur-Secret (X-AutoCert-Signature)"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium mb-1">SMTP Relay (Host:Port)</label>
                <input
                  value={smtpHost}
                  onChange={(e) => setSmtpHost(e.target.value)}
                  placeholder="smtp.firma.intern:25"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "Absender (From)", "Sender (From)")}</label>
                <input
                  value={smtpFrom}
                  onChange={(e) => setSmtpFrom(e.target.value)}
                  placeholder="autocert@example.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "Empfänger (kommagetrennt)", "Recipients (comma-separated)")}</label>
                <input
                  value={smtpTo}
                  onChange={(e) => setSmtpTo(e.target.value)}
                  placeholder="pki@example.com, noc@example.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
            </div>

            {/* Microsoft 365 Graph OAuth2 Mail.Send */}
            <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="text-xs font-bold text-sky-700 dark:text-sky-300">
                    {tr(lang, "Microsoft 365 Graph API (OAuth2 / Entra ID Mail.Send)", "Microsoft 365 Graph API (OAuth2 / Entra ID Mail.Send)")}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {tr(
                      lang,
                      "Moderner OAuth2-Mailversand ohne Basic-Auth SMTP. Benötigt Entra App-Registrierung mit Application-Permission Mail.Send.",
                      "Modern OAuth2 email delivery without Basic Auth SMTP. Requires an Entra app registration with Mail.Send application permission."
                    )}
                  </div>
                </div>
                <label className="inline-flex items-center gap-2 text-xs font-semibold cursor-pointer">
                  <input
                    type="checkbox"
                    checked={m365Enabled}
                    onChange={(e) => setM365Enabled(e.target.checked)}
                  />
                  {tr(lang, "Aktiv", "Enabled")}
                </label>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <input
                  value={m365TenantId}
                  onChange={(e) => setM365TenantId(e.target.value)}
                  placeholder="Entra Tenant ID (GUID)"
                  className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                />
                <input
                  value={m365ClientId}
                  onChange={(e) => setM365ClientId(e.target.value)}
                  placeholder="Client ID (App ID)"
                  className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                />
                <input
                  type="password"
                  value={m365ClientSecret}
                  onChange={(e) => setM365ClientSecret(e.target.value)}
                  placeholder="Client Secret"
                  className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                />
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <input
                  value={m365SenderUpn}
                  onChange={(e) => setM365SenderUpn(e.target.value)}
                  placeholder={tr(lang, "Absender-Postfach (z. B. autocert@example.com)", "Sender Mailbox (e.g. autocert@example.com)")}
                  className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs"
                />
                <input
                  value={m365Recipients}
                  onChange={(e) => setM365Recipients(e.target.value)}
                  placeholder={tr(lang, "Empfänger (kommagetrennt, z. B. pki@example.com)", "Recipients (comma-separated, e.g. pki@example.com)")}
                  className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={busy}
              className="px-5 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {tr(lang, "Alarmkanäle speichern", "Save Alert Channels")}
            </button>
          </form>
        </div>
      )}

      {/* ==================== 3. ACTIVE DIRECTORY & ENTRA ID (SSO) ==================== */}
      {subTab === "sso" && isSuperAdmin && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <form onSubmit={handleSaveSSO} className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold">Active Directory (LDAPS Port 636)</h3>
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.ad_enabled}
                onChange={(e) => setSso({ ...sso, ad_enabled: e.target.checked })}
              />
              AD LDAPS Anmeldung aktivieren
            </label>
            <input
              placeholder="LDAPS Host:Port (z. B. dc01.firma.intern:636)"
              value={sso.ad_ldaps_host_port}
              onChange={(e) => setSso({ ...sso, ad_ldaps_host_port: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <input
              placeholder="Standard UPN Domain-Suffix (z. B. @firma.intern)"
              value={sso.ad_domain_suffix}
              onChange={(e) => setSso({ ...sso, ad_domain_suffix: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <div className="grid grid-cols-2 gap-3">
              <select
                value={sso.ad_default_tenant_id}
                onChange={(e) => setSso({ ...sso, ad_default_tenant_id: e.target.value })}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="">— Standard-Mandant —</option>
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
              <select
                value={sso.ad_default_role}
                onChange={(e) => setSso({ ...sso, ad_default_role: e.target.value })}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="TenantAuditor">TenantAuditor (Read-Only)</option>
                <option value="DeployOperator">DeployOperator</option>
                <option value="PKIOperator">PKIOperator</option>
                <option value="TenantAdmin">TenantAdmin</option>
              </select>
            </div>

            <hr className="border-slate-200 dark:border-slate-800" />

            <h3 className="text-base font-bold">Microsoft Entra ID (OIDC + PKCE S256)</h3>
            <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
              <input
                type="checkbox"
                checked={sso.entra_enabled}
                onChange={(e) => setSso({ ...sso, entra_enabled: e.target.checked })}
              />
              Microsoft Entra ID OIDC aktivieren
            </label>
            <input
              placeholder="Entra Directory (Tenant) ID"
              value={sso.entra_tenant_id}
              onChange={(e) => setSso({ ...sso, entra_tenant_id: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <input
              placeholder="Application (Client) ID"
              value={sso.entra_client_id}
              onChange={(e) => setSso({ ...sso, entra_client_id: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <input
              type="password"
              placeholder="Client Secret (optional bei Public PKCE)"
              value={sso.entra_client_secret || ""}
              onChange={(e) => setSso({ ...sso, entra_client_secret: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <input
              placeholder="Redirect URL (z. B. https://autocert.firma.ch:8443/auth/entra/callback)"
              value={sso.entra_redirect_url}
              onChange={(e) => setSso({ ...sso, entra_redirect_url: e.target.value })}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />

            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              SSO-Konfiguration speichern
            </button>
          </form>

          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4 h-fit">
            <h3 className="text-base font-bold">AD LDAPS Verbindungstest</h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              Testet einen TLS-1.2/1.3-geschützten LDAP Simple Bind direkt gegen den eingetragenen Domain Controller (Port 636).
            </p>
            <input
              placeholder="Test-Benutzer UPN (z. B. pki-test@firma.intern)"
              value={adTestUser}
              onChange={(e) => setAdTestUser(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <input
              type="password"
              placeholder="Test-Passwort"
              value={adTestPass}
              onChange={(e) => setAdTestPass(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
            <button
              type="button"
              onClick={handleTestAD}
              disabled={busy || !sso.ad_ldaps_host_port}
              className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              AD LDAPS Bind testen
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
