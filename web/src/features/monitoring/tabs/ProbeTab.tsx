import React, { useState } from "react";
import { Search } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useMonitoringCtx } from "../MonitoringContext";
import { Button } from "../../../components/ui/Button";
import { Field } from "../../../components/Field";
import { fieldInput } from "../../../components/ui/Steps";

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
    <section className="rounded-xl border border-line bg-surface min-w-0">
      <div className="px-5 py-3 border-b border-line">
        <h3 className="text-sm font-semibold flex items-center gap-2">
          <Search className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("targets.liveTlsStarttlsLdaps")}
        </h3>
        <p className="text-xs text-ink-muted mt-0.5">{t("targets.checksRealTimeDelivered")}</p>
      </div>
      <form onSubmit={handleRunProbe} className="px-5 py-4 grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-[2fr_7rem_2fr_auto] gap-3 items-end border-b border-line">
        <Field label={t("monitoring.epHost")}>
          <input value={probeHost} onChange={(e) => setProbeHost(e.target.value)} required className={fieldInput} />
        </Field>
        <Field label={t("monitoring.epPort")}>
          <input type="number" min={1} max={65535} value={probePort} onChange={(e) => setProbePort(Number(e.target.value))} required className={fieldInput} />
        </Field>
        <Field label={t("monitoring.epProtocol")}>
          <select value={probeProto} onChange={(e) => setProbeProto(e.target.value)} className={fieldInput}>
            <option value="https">HTTPS / SSL-VPN / Web (443, 8443, 10443)</option>
            <option value="ldaps">Active Directory LDAPS (636)</option>
            <option value="smtp_starttls">{t("targets.mailServerSmtpStarttls")}</option>
            <option value="imaps">IMAPS (993)</option>
            <option value="rdp_tls">{t("targets.microsoftRdpTerminalServer")}</option>
          </select>
        </Field>
        <Button variant="primary" type="submit" disabled={busy}>
          {t("targets.checkEndpointLiveNow")}
        </Button>
      </form>
      <div className="px-5 py-4 space-y-3">
        <h4 className="text-xs font-semibold text-ink-muted">{t("targets.liveMeasurementResult")}</h4>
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
                <span className="px-2 py-0.5 rounded-full bg-raised font-mono">
                  {probeOut.tls_version}
                </span>
              )}
              {typeof probeOut.key_exchange === "string" && probeOut.key_exchange && (
                <span
                  className={`px-2 py-0.5 rounded-full font-mono font-semibold ${
                    probeOut.key_exchange.includes("MLKEM")
                      ? "bg-violet-500/15 text-violet-700 dark:text-violet-300"
                      : "bg-raised"
                  }`}
                >
                  {probeOut.key_exchange.includes("MLKEM") ? t("targets.pqcKex", { kex: probeOut.key_exchange }) : probeOut.key_exchange}
                </span>
              )}
            </div>
            <pre className="p-4 rounded-lg bg-inset border border-line text-xs font-mono overflow-x-auto">
              {JSON.stringify(probeOut, null, 2)}
            </pre>
          </>
        ) : (
          <p className="text-sm text-ink-faint">{t("targets.probeEmpty")}</p>
        )}
      </div>
    </section>
  );
}
