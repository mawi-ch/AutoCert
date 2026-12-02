import React from "react";
import { Send } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";

export function AlertsTab() {
  const { t } = useI18n();
  const {
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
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
    loadAll,
  } = useMonitoringCtx();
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
      pushToast("ok", t("monitoring.alertChannelsSaved"));
      onFirewallChange?.(t("monitoring.alertChannelsTeamsPsa"));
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
      pushToast("ok", t("monitoring.testAlertSentConfigured"));
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-3xl space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-base font-bold">{t("monitoring.tenantAlertChannelsDeduplicated")}</h3>
            <p className="text-xs text-slate-600 dark:text-slate-400">
              {t("monitoring.expiryWarningsUnreachableEndpoints")}
            </p>
          </div>
          <button
            type="button"
            onClick={handleTestAlert}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" /> {t("monitoring.sendTestAlert")}
          </button>
        </div>

        <form onSubmit={handleSaveAlerts} className="space-y-4">
          <div>
            <label className="block text-xs font-medium mb-1">
              Microsoft Teams Workflow / Adaptive Card Webhook URL
            </label>
            <input
              value={teamsUrl}
              onChange={(e) => setTeamsUrl(e.target.value)}
              placeholder="https://prod-xx.westeurope.logic.azure.com/workflows/..."
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium mb-1">{t("monitoring.psaTicketSystemWebhook")}</label>
              <input
                value={ticketUrl}
                onChange={(e) => setTicketUrl(e.target.value)}
                placeholder="https://psa.firma.ch/api/autocert-webhook"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("monitoring.webhookHmacSha256Secret")}</label>
              <input
                type="password"
                value={ticketKey}
                onChange={(e) => setTicketKey(e.target.value)}
                placeholder={t("monitoring.signatureSecretXAutocert")}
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
              <label className="block text-xs font-medium mb-1">{t("monitoring.senderFrom")}</label>
              <input
                value={smtpFrom}
                onChange={(e) => setSmtpFrom(e.target.value)}
                placeholder="autocert@example.com"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("monitoring.recipientsCommaSeparated")}</label>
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
                  {t("monitoring.microsoft365GraphApi")}
                </div>
                <div className="text-[11px] text-slate-500 dark:text-slate-400">
                  {t("monitoring.modernOauth2EmailDelivery")}
                </div>
              </div>
              <label className="inline-flex items-center gap-2 text-xs font-semibold cursor-pointer">
                <input type="checkbox" checked={m365Enabled} onChange={(e) => setM365Enabled(e.target.checked)} />
                {t("common.enabled")}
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
                placeholder={t("monitoring.clientSecret")}
                className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs font-mono"
              />
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                value={m365SenderUpn}
                onChange={(e) => setM365SenderUpn(e.target.value)}
                placeholder={t("monitoring.senderMailboxEG")}
                className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs"
              />
              <input
                value={m365Recipients}
                onChange={(e) => setM365Recipients(e.target.value)}
                placeholder={t("monitoring.recipientsCommaSeparatedE")}
                className="px-3 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={busy}
            className="px-5 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
          >
            {t("monitoring.saveAlertChannels")}
          </button>
        </form>
      </div>
    </>
  );
}
