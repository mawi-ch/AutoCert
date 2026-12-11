import React, { useState } from "react";
import { Search } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";

export function ProbeTab() {
  const { t } = useI18n();
  const { pushToast, busy, setBusy } = useMonitoringCtx();
  // Live-TLS Scanner
  const [probeHost, setProbeHost] = useState("github.com");
  const [probePort, setProbePort] = useState(443);
  const [probeProto, setProbeProto] = useState("https");
  const [probeOut, setProbeOut] = useState<Record<string, unknown> | null>(null);
  async function handleRunProbe(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<Record<string, unknown>>("/api/v1/monitoring/probe", {
        method: "POST",
        body: { host: probeHost, port: Number(probePort), protocol: probeProto },
      });
      setProbeOut(out);
      pushToast("ok", t("common.liveTlsCheckCompleted", { probeHost, probePort }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-lg font-bold mb-1 flex items-center gap-2">
            <Search className="w-4 h-4 text-sky-400" /> {t("targets.liveTlsStarttlsLdaps")}
          </h3>
          <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">{t("targets.checksRealTimeDelivered")}</p>
          <form onSubmit={handleRunProbe} className="space-y-3">
            <div className="grid grid-cols-3 gap-3">
              <input
                value={probeHost}
                onChange={(e) => setProbeHost(e.target.value)}
                placeholder="github.com"
                required
                className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
              <input
                type="number"
                value={probePort}
                onChange={(e) => setProbePort(Number(e.target.value))}
                required
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <select
              value={probeProto}
              onChange={(e) => setProbeProto(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            >
              <option value="https">HTTPS / SSL-VPN / Web (443, 8443, 10443)</option>
              <option value="ldaps">Active Directory LDAPS (636)</option>
              <option value="smtp_starttls">{t("targets.mailServerSmtpStarttls")}</option>
              <option value="imaps">IMAPS (993)</option>
              <option value="rdp_tls">{t("targets.microsoftRdpTerminalServer")}</option>
            </select>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("targets.checkEndpointLiveNow")}
            </button>
          </form>
        </div>

        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <h3 className="text-lg font-bold">{t("targets.liveMeasurementResult")}</h3>
          {probeOut ? (
            <>
              <div className="flex flex-wrap gap-2 text-xs">
                {typeof probeOut.health_state === "string" && (
                  <span
                    className={`px-2.5 py-0.5 rounded-full font-semibold ${
                      probeOut.health_state === "healthy"
                        ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        : probeOut.health_state === "warning"
                          ? "bg-amber-500/20 text-amber-800 dark:text-amber-200"
                          : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    }`}
                  >
                    {probeOut.health_state}
                  </span>
                )}
                {typeof probeOut.chain_valid === "boolean" && (
                  <span
                    className={`px-2 py-0.5 rounded-full font-semibold ${
                      probeOut.chain_valid
                        ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    }`}
                  >
                    {probeOut.chain_valid ? t("targets.probeChainOk") : t("targets.probeChainFail")}
                  </span>
                )}
                {typeof probeOut.hostname_valid === "boolean" && (
                  <span
                    className={`px-2 py-0.5 rounded-full font-semibold ${
                      probeOut.hostname_valid
                        ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                        : "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                    }`}
                  >
                    {probeOut.hostname_valid ? t("targets.probeHostOk") : t("targets.probeHostFail")}
                  </span>
                )}
                {typeof probeOut.tls_version === "string" && (
                  <span className="px-2 py-0.5 rounded-full bg-slate-100 dark:bg-slate-800 font-mono">
                    {probeOut.tls_version}
                  </span>
                )}
                {typeof probeOut.key_exchange === "string" && probeOut.key_exchange && (
                  <span
                    className={`px-2 py-0.5 rounded-full font-mono font-semibold ${
                      probeOut.key_exchange.includes("MLKEM")
                        ? "bg-violet-500/15 text-violet-700 dark:text-violet-300"
                        : "bg-slate-100 dark:bg-slate-800"
                    }`}
                  >
                    {probeOut.key_exchange.includes("MLKEM") ? t("targets.pqcKex", { kex: probeOut.key_exchange }) : probeOut.key_exchange}
                  </span>
                )}
              </div>
              <pre className="p-4 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">
                {JSON.stringify(probeOut, null, 2)}
              </pre>
            </>
          ) : (
            <p className="text-sm text-slate-500">
              {t("targets.clickCheckEndpointLive")} <code>github.com:443</code>).
            </p>
          )}
        </div>
      </div>
    </>
  );
}
