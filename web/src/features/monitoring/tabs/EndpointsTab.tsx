import React, { useState } from "react";
import { CheckCircle2, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useMonitoringCtx } from "../MonitoringContext";
import { Field } from "../../../components/Field";
import { statusLabel } from "../../../lib/labels";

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
  // Form only on demand; without endpoints it is the empty state.
  const [showForm, setShowForm] = useState(false);
  const formOpen = showForm || endpoints.length === 0;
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
  return (
    <>
      <div className="space-y-6">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {formOpen && (
          <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Plus className="w-4 h-4 text-sky-500" /> {t("monitoring.monitorTlsEndpointContinuously")}
            </h3>
            <form onSubmit={handleAddEndpoint} className="space-y-3">
              <Field label={t("monitoring.epName")}>
                <input
                  value={epName}
                  onChange={(e) => setEpName(e.target.value)}
                  placeholder={t("monitoring.nameEGExchange")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </Field>
              <div className="grid grid-cols-3 gap-2">
                <div className="col-span-2">
                <Field label={t("monitoring.epHost")}>
                <input
                  value={epHost}
                  onChange={(e) => setEpHost(e.target.value)}
                  required
                  placeholder="mail.example.com"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                </Field>
                </div>
                <Field label={t("monitoring.epPort")}>
                <input
                  type="number"
                  value={epPort}
                  onChange={(e) => setEpPort(Number(e.target.value))}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
                </Field>
              </div>
              <Field label={t("monitoring.epProtocol")}>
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
              </Field>
              <Field label={t("monitoring.epExpectedCert")} hint={t("monitoring.epExpectedCertHint")}>
              <select
                value={epExpectedCert}
                onChange={(e) => setEpExpectedCert(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="">{t("monitoring.optionalCheckExpectedCertificate")}</option>
                {certs.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.common_name})
                  </option>
                ))}
              </select>
              </Field>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
              >
                {t("monitoring.createEndpointCheckNow")}
              </button>
            </form>

            <div className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
              <div className="font-semibold">{t("monitoring.prtgPrometheusEndpoints")}</div>
              <div className="font-mono text-sky-600 dark:text-sky-400">
                GET /api/v1/monitoring/summary (PRTG REST Custom v2)
              </div>
              <div className="font-mono text-sky-600 dark:text-sky-400">GET /api/v1/metrics (Prometheus / Checkmk)</div>
            </div>
          </div>
          )}

          <div className={`${formOpen ? "lg:col-span-7" : "lg:col-span-12"} p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800`}>
            <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
              <h3 className="text-base font-bold">
                {t("monitoring.monitoredTlsEndpoints", { count: endpoints.length })}
              </h3>
              {endpoints.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowForm(!showForm)}
                  aria-expanded={showForm}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {showForm ? t("monitoring.closeForm") : t("monitoring.addEndpoint")}
                </button>
              )}
            </div>
            {endpoints.length === 0 ? (
              <p className="text-sm text-slate-500">{t("monitoring.permanentEndpointsConfiguredYet")}</p>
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
                        <span
                          className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${healthBadge(ep.health_state)}`}
                        >
                          {statusLabel(t, ep.health_state)}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-600 dark:text-slate-400 mt-0.5 flex flex-wrap items-center gap-1.5">
                        <span>
                          {ep.protocol}://{ep.host}:{ep.port} {t("monitoring.remainingLifetime")} {ep.days_remaining}{" "}
                          {t("monitoring.days")}
                        </span>
                        {ep.tls_version && (
                          <span className="px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-[10px]">{ep.tls_version}</span>
                        )}
                        {ep.key_exchange && (
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                              ep.key_exchange.includes("MLKEM")
                                ? "bg-violet-500/15 text-violet-700 dark:text-violet-300"
                                : "bg-slate-200 dark:bg-slate-800"
                            }`}
                          >
                            {ep.key_exchange.includes("MLKEM") ? t("targets.pqcKex", { kex: ep.key_exchange }) : ep.key_exchange}
                          </span>
                        )}
                        {ep.hostname_valid === false && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-700 dark:text-rose-300 text-[10px] font-sans font-semibold">
                            {t("monitoring.epHostMismatch")}
                          </span>
                        )}
                      </div>
                      {ep.last_error && (
                        <div className="text-xs text-rose-600 dark:text-rose-400 mt-1">{ep.last_error}</div>
                      )}
                    </div>
                    <div className="flex items-center gap-2">
                      {can("probe") && (
                        <button
                          onClick={() => handleCheckEndpoint(ep.id)}
                          disabled={busy}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                        >
                          <RefreshCw className="w-3.5 h-3.5" /> {t("monitoring.check")}
                        </button>
                      )}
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
            <ShieldAlert className="w-4 h-4 text-amber-500" /> {t("monitoring.incidentsAlertHistory", { count: incidents.length })}
          </h3>
          {incidents.length === 0 ? (
            <p className="text-sm text-slate-500">{t("monitoring.incidentsMonitoredCertificatesHealthy")}</p>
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
                      <CheckCircle2 className="w-3.5 h-3.5" /> {t("monitoring.close")}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
