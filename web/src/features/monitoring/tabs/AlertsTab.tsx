import React, { useState } from "react";
import { Send } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";
import { Field } from "../../../components/Field";
import { secretInputProps } from "../../../lib/noAutofill";

const input = "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";
const csv = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

/** Alarmkanäle als Karten: je Kanal Status, Hilfe, Felder und ein eigener Test (speichert vorher alle Kanäle). */
export function AlertsTab() {
  const { t } = useI18n();
  const s = useMonitoringCtx();
  const { pushToast, busy, setBusy } = s;
  // Aufgeklappt: eingerichtete Kanäle; sobald man auf- oder zuklappt bzw. tippt, gilt die eigene Wahl.
  const [open, setOpen] = useState<Record<string, boolean>>({});
  const keepOpen = (id: string, v: boolean) => setOpen((o) => (o[id] === v ? o : { ...o, [id]: v }));

  async function save() {
    await apiRequest("/api/v1/monitoring/alerts/config", {
      method: "PUT",
      body: {
        teams_webhook_url: s.teamsUrl,
        ticket_hook_url: s.ticketUrl,
        ticket_hmac_key: s.ticketKey,
        smtp_host_port: s.smtpHost,
        smtp_from: s.smtpFrom,
        smtp_to: csv(s.smtpTo),
        m365_enabled: s.m365Enabled,
        m365_tenant_id: s.m365TenantId,
        m365_client_id: s.m365ClientId,
        m365_client_secret: s.m365ClientSecret,
        m365_sender_upn: s.m365SenderUpn,
        m365_recipients: csv(s.m365Recipients),
      },
    });
    s.onFirewallChange?.(t("monitoring.alertChannelsTeamsPsa"));
  }

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    void run(async () => {
      await save();
      pushToast("ok", t("monitoring.alertChannelsSaved"));
    });
  };
  const handleTest = (channel: string, name: string) =>
    run(async () => {
      await save();
      await apiRequest("/api/v1/monitoring/alerts/test", { method: "POST", body: { channel } });
      pushToast("ok", t("monitoring.testChannelOk", { name }));
    });

  const channels = [
    {
      id: "teams",
      name: t("monitoring.chTeams"),
      help: t("monitoring.chTeamsHelp"),
      on: !!s.teamsUrl,
      fields: (
        <Field label={t("monitoring.teamsUrl")}>
          <input value={s.teamsUrl} onChange={(e) => s.setTeamsUrl(e.target.value)} placeholder="https://prod-xx.westeurope.logic.azure.com/workflows/..." className={`${input} font-mono`} />
        </Field>
      ),
    },
    {
      id: "smtp",
      name: t("monitoring.chSmtp"),
      help: t("monitoring.chSmtpHelp"),
      on: !!s.smtpHost && csv(s.smtpTo).length > 0,
      fields: (
        <div className="grid sm:grid-cols-3 gap-3">
          <Field label={t("monitoring.smtpHost")}>
            <input value={s.smtpHost} onChange={(e) => s.setSmtpHost(e.target.value)} placeholder="smtp.firma.intern:25" className={`${input} font-mono`} />
          </Field>
          <Field label={t("monitoring.senderFrom")}>
            <input value={s.smtpFrom} onChange={(e) => s.setSmtpFrom(e.target.value)} placeholder="autocert@example.com" className={input} />
          </Field>
          <Field label={t("monitoring.recipientsCommaSeparated")}>
            <input value={s.smtpTo} onChange={(e) => s.setSmtpTo(e.target.value)} placeholder="pki@example.com, noc@example.com" className={input} />
          </Field>
        </div>
      ),
    },
    {
      id: "m365",
      name: t("monitoring.microsoft365GraphApi"),
      help: t("monitoring.modernOauth2EmailDelivery"),
      on: s.m365Enabled && !!s.m365TenantId && !!s.m365ClientId && !!s.m365SenderUpn && csv(s.m365Recipients).length > 0,
      fields: (
        <div className="space-y-3">
          <label className="inline-flex items-center gap-2 text-xs font-semibold cursor-pointer">
            <input type="checkbox" checked={s.m365Enabled} onChange={(e) => s.setM365Enabled(e.target.checked)} />
            {t("common.enabled")}
          </label>
          <div className="grid sm:grid-cols-3 gap-3">
            <Field label={t("monitoring.m365TenantId")}>
              <input value={s.m365TenantId} onChange={(e) => s.setM365TenantId(e.target.value)} className={`${input} font-mono`} />
            </Field>
            <Field label={t("monitoring.m365ClientId")}>
              <input value={s.m365ClientId} onChange={(e) => s.setM365ClientId(e.target.value)} className={`${input} font-mono`} />
            </Field>
            <Field label={t("monitoring.clientSecret")}>
              <input type="password" {...secretInputProps} value={s.m365ClientSecret} onChange={(e) => s.setM365ClientSecret(e.target.value)} className={`${input} font-mono`} />
            </Field>
          </div>
          <div className="grid sm:grid-cols-2 gap-3">
            <Field label={t("monitoring.senderMailboxEG")}>
              <input value={s.m365SenderUpn} onChange={(e) => s.setM365SenderUpn(e.target.value)} className={input} />
            </Field>
            <Field label={t("monitoring.recipientsCommaSeparatedE")}>
              <input value={s.m365Recipients} onChange={(e) => s.setM365Recipients(e.target.value)} className={input} />
            </Field>
          </div>
        </div>
      ),
    },
    {
      id: "ticket",
      name: t("monitoring.chTicket"),
      help: t("monitoring.chTicketHelp"),
      on: !!s.ticketUrl,
      fields: (
        <div className="grid sm:grid-cols-2 gap-3">
          <Field label={t("monitoring.psaTicketSystemWebhook")}>
            <input value={s.ticketUrl} onChange={(e) => s.setTicketUrl(e.target.value)} placeholder="https://psa.firma.ch/api/autocert-webhook" className={`${input} font-mono`} />
          </Field>
          <Field label={t("monitoring.webhookHmacSha256Secret")}>
            <input type="password" {...secretInputProps} value={s.ticketKey} onChange={(e) => s.setTicketKey(e.target.value)} placeholder={t("monitoring.signatureSecretXAutocert")} className={`${input} font-mono`} />
          </Field>
        </div>
      ),
    },
  ];

  return (
    <form onSubmit={handleSave} className="max-w-3xl space-y-4">
      <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-base font-bold">{t("monitoring.alertWhenTitle")}</h3>
        <ul className="mt-2 text-xs text-slate-600 dark:text-slate-400 list-disc pl-5 space-y-1">
          <li>{t("monitoring.alertWhenExpiry")}</li>
          <li>{t("monitoring.alertWhenEndpoint")}</li>
          <li>{t("monitoring.alertWhenInventory")}</li>
          <li>{t("monitoring.alertWhenFailure")}</li>
        </ul>
        <p className="mt-2 text-xs text-slate-500">{t("monitoring.expiryWarningsUnreachableEndpoints")}</p>
        <p role="status" className="mt-3 text-sm font-semibold">
          {channels.some((c) => c.on)
            ? t("monitoring.activeChannels", { list: channels.filter((c) => c.on).map((c) => c.name).join(", ") })
            : t("monitoring.noChannelYet")}
        </p>
      </div>

      {channels.map((c) => (
        <details
          key={c.id}
          open={open[c.id] ?? c.on}
          onToggle={(e) => keepOpen(c.id, e.currentTarget.open)}
          className="group p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800"
        >
          <summary className="text-sm font-bold flex flex-wrap items-center gap-2 min-w-0 break-words cursor-pointer select-none">
            {c.name}
            <span
              className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                c.on ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400"
              }`}
            >
              {c.on ? t("monitoring.channelConfigured") : t("monitoring.channelOff")}
            </span>
          </summary>
          <div className="mt-3 space-y-3" onInput={() => keepOpen(c.id, true)}>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <p className="text-xs text-slate-500 dark:text-slate-400 min-w-0 flex-1">{c.help}</p>
              <button
                type="button"
                onClick={() => void handleTest(c.id, c.name)}
                disabled={busy || !c.on}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" aria-hidden="true" /> {t("monitoring.sendTestAlert")}
              </button>
            </div>
            {c.fields}
          </div>
        </details>
      ))}

      <button type="submit" disabled={busy} className="px-5 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer">
        {t("monitoring.saveAlertChannels")}
      </button>
    </form>
  );
}
