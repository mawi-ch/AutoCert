import { useEffect, useState } from "react";
import { apiRequest, isAbortError } from "../../api";
import { useI18n, type MessageKey } from "../../i18n";
import { stepTexts } from "../public-acme/AcmeJobLog";
import { fmtTimestamp } from "./CertInspectPanel";
import { groupRepeats } from "../../lib/certState";
import { ErrorHintLine } from "../../components/ErrorText";

interface CertEvent {
  at: string;
  cert_id: string;
  code: string;
  args?: Record<string, string>;
}

// Event codes from the server (internal/scheduler, deploy, pki) -> texts; ACME order steps reuse the order log texts.
const eventTexts: Record<string, MessageKey> = {
  ...stepTexts,
  renewed: "vault.evRenewed",
  renew_failed: "vault.evRenewFailed",
  ari_window: "vault.evAriWindow",
  deployed: "vault.evDeployed",
  deploy_failed: "vault.evDeployFailed",
  deploy_queued: "vault.evDeployQueued",
  revoked: "vault.evRevoked",
  issuer_fallback: "vault.evIssuerFallback",
};

const isoDateTime = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;

/** Timeline of a certificate and all its renewals (order steps, renewals, deployments, revocation), newest first. */
export function CertTimeline({ certId }: { certId: string }) {
  const { t, lang } = useI18n();
  const [events, setEvents] = useState<CertEvent[] | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    const ctrl = new AbortController();
    setEvents(null);
    setError("");
    apiRequest<CertEvent[]>(`/api/v1/certificates/${certId}/events`, { signal: ctrl.signal })
      .then(setEvents)
      .catch((e: unknown) => {
        if (!isAbortError(e)) setError(e instanceof Error ? e.message : String(e));
      });
    return () => ctrl.abort();
  }, [certId]);

  const text = (ev: CertEvent) => {
    const key = eventTexts[ev.code];
    if (!key) return ev.code;
    const args: Record<string, string> = {};
    for (const [k, v] of Object.entries(ev.args ?? {})) {
      args[k] = isoDateTime.test(v) ? fmtTimestamp(v, lang).local : v;
    }
    return t(key, args);
  };

  return (
    <div className="space-y-2">
      <h4 className="text-sm font-semibold">{t("vault.timelineTitle")}</h4>
      {error && <p className="text-xs text-rose-600 dark:text-rose-400 break-words">{error}</p>}
      {!error && events === null && <p className="text-xs text-slate-500">{t("vault.chkLoading")}</p>}
      {events?.length === 0 && <p className="text-xs text-slate-500">{t("vault.timelineEmpty")}</p>}
      {!!events?.length && (
        <ol className="text-xs divide-y divide-line rounded-lg border border-line">
          {/* Retries repeat the same failure every cycle: one line with a count instead of a wall of copies. */}
          {groupRepeats(events, (ev) => ev.cert_id + text(ev)).map(({ item: ev, count, oldest }, i) => (
            <li key={i} className="px-3 py-2 flex flex-wrap gap-x-3 gap-y-0.5 min-w-0">
              <span className="shrink-0 font-mono tabular-nums text-ink-faint">{fmtTimestamp(ev.at, lang).local}</span>
              <span
                className={`min-w-0 break-words ${
                  ev.code.endsWith("_failed")
                    ? "text-rose-700 dark:text-rose-300"
                    : ev.cert_id !== certId
                      ? "text-slate-500 dark:text-slate-400"
                      : ""
                }`}
              >
                {text(ev)}
                {count > 1 && (
                  <span className="ml-1.5 text-ink-faint">
                    {t("vault.timelineRepeat", { count, time: fmtTimestamp(oldest.at, lang).local })}
                  </span>
                )}
                <ErrorHintLine text={ev.args?.error} />
              </span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
