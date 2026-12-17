import React, { useState } from "react";
import { CheckCircle2, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useMonitoringCtx } from "../MonitoringContext";
import { Field } from "../../../components/Field";
import { statusLabel } from "../../../lib/labels";
import { Button } from "../../../components/ui/Button";
import { FormPanel, ListPanel, listRow } from "../../../components/ui/ListPanel";
import { fieldInput } from "../../../components/ui/Steps";
import { ErrorText } from "../../../components/ErrorText";

export function EndpointsTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { certs, onRefresh, onFirewallChange, pushToast, busy, setBusy, endpoints, incidents, loadAll } =
    useMonitoringCtx();
  // endpoint form
  const [epName, setEpName] = useState("");
  const [epHost, setEpHost] = useState("");
  const [epPort, setEpPort] = useState(443);
  const [epProto, setEpProto] = useState("https");
  const [epExpectedCert, setEpExpectedCert] = useState("");
  const [showForm, setShowForm] = useState(false);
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
      setShowForm(false);
      pushToast("ok", t("monitoring.monitoringEndpointSavedChecked"));
      onFirewallChange?.(t("monitoring.firewallHintEndpoint", { host: epHost, port: epPort }));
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
      pushToast("ok", t("monitoring.endpointReCheckedSuccessfully"));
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
      title: t("monitoring.deleteMonitoredEndpoint"),
      message: t("monitoring.longerMonitoredOpenAlerts", { name }),
      confirmLabel: t("common.delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/monitoring/endpoints/${id}`, { method: "DELETE" });
      pushToast("ok", t("monitoring.monitoringEndpointRemoved"));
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
      pushToast("ok", t("monitoring.incidentClosed"));
      await loadAll();
      await onRefresh();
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
  const addButton = can("manage_pki") && (
    <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
      <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("monitoring.addEndpoint")}
    </Button>
  );
  return (
    <div className="space-y-6">
      <ListPanel
        title={t("monitoring.monitoredTlsEndpointsTitle")}
        count={endpoints.length}
        action={endpoints.length > 0 && addButton}
        empty={
          endpoints.length === 0 && (
            <>
              <p>{t("monitoring.permanentEndpointsConfiguredYet")}</p>
              {addButton}
            </>
          )
        }
      >
        {endpoints.map((ep) => (
          <li key={ep.id} className={`${listRow} flex flex-wrap items-center justify-between gap-3`}>
            <div className="min-w-0">
              <div className="font-semibold text-sm flex flex-wrap items-center gap-2">
                <span className="break-words">{ep.name}</span>
                <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${healthBadge(ep.health_state)}`}>
                  {statusLabel(t, ep.health_state)}
                </span>
              </div>
              <div className="text-xs text-ink-muted mt-0.5 flex flex-wrap items-center gap-1.5">
                <span className="font-mono [overflow-wrap:anywhere]">
                  {ep.protocol}://{ep.host}:{ep.port}
                </span>
                <span>
                  {t("monitoring.remainingLifetime")} {ep.days_remaining} {t("monitoring.days")}
                </span>
                {ep.tls_version && <span className="px-1.5 py-0.5 rounded bg-raised text-[10px] font-mono">{ep.tls_version}</span>}
                {ep.key_exchange && (
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold ${
                      ep.key_exchange.includes("MLKEM") ? "bg-violet-500/15 text-violet-700 dark:text-violet-300" : "bg-raised"
                    }`}
                  >
                    {ep.key_exchange.includes("MLKEM") ? t("targets.pqcKex", { kex: ep.key_exchange }) : ep.key_exchange}
                  </span>
                )}
                {ep.hostname_valid === false && (
                  <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-700 dark:text-rose-300 text-[10px] font-semibold">
                    {t("monitoring.epHostMismatch")}
                  </span>
                )}
              </div>
              {ep.last_error && (
                <div className="text-xs text-rose-700 dark:text-rose-300 mt-1">
                  <ErrorText text={ep.last_error} />
                </div>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              {can("probe") && (
                <Button size="sm" onClick={() => handleCheckEndpoint(ep.id)} disabled={busy}>
                  <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> {t("monitoring.check")}
                </Button>
              )}
              {can("manage_pki") && (
                <button
                  type="button"
                  onClick={() => handleDeleteEndpoint(ep.id)}
                  disabled={busy}
                  aria-label={t("monitoring.deleteMonitoredEndpoint")}
                  className="p-2 rounded-lg text-ink-faint hover:text-rose-600 dark:hover:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                >
                  <Trash2 className="w-4 h-4" aria-hidden="true" />
                </button>
              )}
            </div>
          </li>
        ))}
      </ListPanel>

      <ListPanel
        title={
          <span className="inline-flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-500" aria-hidden="true" /> {t("monitoring.incidentsTitle")}
          </span>
        }
        count={incidents.length}
        empty={incidents.length === 0 && <p>{t("monitoring.incidentsMonitoredCertificatesHealthy")}</p>}
      >
        {incidents.map((inc) => (
          <li key={inc.id} className={`${listRow} flex flex-wrap items-center justify-between gap-3`}>
            <div className="min-w-0">
              <div className="text-sm font-semibold flex flex-wrap items-center gap-2">
                <span className="break-words">{inc.title}</span>
                <span
                  className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                    inc.state === "resolved"
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                  }`}
                >
                  {statusLabel(t, inc.state)}
                </span>
              </div>
              <div className="text-xs text-ink-muted mt-0.5 break-words"><ErrorText text={inc.details} /></div>
            </div>
            {inc.state !== "resolved" && (
              <Button size="sm" onClick={() => handleResolveIncident(inc.id)} disabled={busy}>
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" /> {t("monitoring.close")}
              </Button>
            )}
          </li>
        ))}
      </ListPanel>

      <div className="text-xs text-ink-faint space-y-0.5">
        <p>{t("monitoring.prtgPrometheusEndpoints")}</p>
        <code className="block font-mono">GET /api/v1/monitoring/summary (PRTG REST Custom v2)</code>
        <code className="block font-mono">GET /api/v1/metrics (Prometheus / Checkmk)</code>
      </div>

      {showForm && (
        <FormPanel
          title={t("monitoring.monitorTlsEndpointContinuously")}
          submitLabel={t("monitoring.createEndpointCheckNow")}
          busy={busy}
          onSubmit={handleAddEndpoint}
          onClose={() => setShowForm(false)}
        >
          <Field label={t("monitoring.epName")}>
            <input value={epName} onChange={(e) => setEpName(e.target.value)} placeholder={t("monitoring.nameEGExchange")} className={fieldInput} />
          </Field>
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <Field label={t("monitoring.epHost")}>
                <input value={epHost} onChange={(e) => setEpHost(e.target.value)} required placeholder="mail.example.com" className={`${fieldInput} font-mono`} />
              </Field>
            </div>
            <Field label={t("monitoring.epPort")}>
              <input type="number" value={epPort} onChange={(e) => setEpPort(Number(e.target.value))} required className={fieldInput} />
            </Field>
          </div>
          <Field label={t("monitoring.epProtocol")}>
            <select value={epProto} onChange={(e) => setEpProto(e.target.value)} className={fieldInput}>
              <option value="https">HTTPS (443, 8443, 10443)</option>
              <option value="ldaps">Active Directory LDAPS (636)</option>
              <option value="smtp_starttls">SMTP + STARTTLS (25 / 587)</option>
              <option value="imaps">IMAPS (993)</option>
              <option value="rdp_tls">Microsoft RDP TLS (3389)</option>
            </select>
          </Field>
          <Field label={t("monitoring.epExpectedCert")} hint={t("monitoring.epExpectedCertHint")}>
            <select value={epExpectedCert} onChange={(e) => setEpExpectedCert(e.target.value)} className={fieldInput}>
              <option value="">{t("monitoring.optionalCheckExpectedCertificate")}</option>
              {certs.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.name} ({c.common_name})
                </option>
              ))}
            </select>
          </Field>
        </FormPanel>
      )}
    </div>
  );
}
