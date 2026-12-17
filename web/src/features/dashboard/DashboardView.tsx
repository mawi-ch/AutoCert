import { useState } from "react";
import {
  ChevronDown,
  Check,
  CheckCircle2,
  Circle,
  LayoutDashboard,
  CircleSlash,
  RotateCcw,
  SkipForward,
} from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { RestartHint } from "../../components/RestartHint";
import { useOnboarding } from "../wizard/useOnboarding";
import { PageHeader } from "../../components/ui/PageHeader";
import { Button } from "../../components/ui/Button";
import { LocalhostHint } from "../wizard/LocalhostHint";
import { CrlBaseCallout } from "../../components/CrlBaseCallout";
import { ErrorText } from "../../components/ErrorText";
import { Lifeline } from "../../components/Lifeline";
import { attention, attentionTitle, isLive, type Attention } from "../../lib/certState";
import { fmtTimestamp } from "../vault/CertInspectPanel";

const panel = "rounded-xl border border-line bg-surface min-w-0";
const panelHead = "flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 px-5 py-3 border-b border-line";

export function DashboardView() {
  const { t, lang } = useI18n();
  const { navigate, tenants, selectedTenantId, summary, certs, targets, audits } = useApp();
  const [stepsOpen, setStepsOpen] = useState(
    () => localStorage.getItem("autocert.firstStepsCollapsed") !== "1",
  );
  const toggleSteps = () => {
    localStorage.setItem("autocert.firstStepsCollapsed", stepsOpen ? "1" : "0");
    setStepsOpen(!stepsOpen);
  };
  const items = attention(certs, targets, summary);
  // The next expiries: what counts in daily operation.
  const soonest = certs
    .filter((c) => isLive(c) && c.not_after)
    .sort((a, b) => a.not_after.localeCompare(b.not_after))
    .slice(0, 6);
  const activeTenant = tenants.find((x) => x.id === selectedTenantId);
  const { tracks, setSkipped } = useOnboarding();
  const steps = tracks.flatMap((tr) => tr.steps);
  const stepsDone = steps.filter((s) => s.done || s.skipped).length; // bar: done + skipped
  const stepsSkipped = steps.filter((s) => !s.done && s.skipped).length;

  const action = (a: Attention): [string, () => void] => {
    switch (a.kind) {
      case "deploy_failed":
        return [t("dashboard.actSystems"), () => navigate("targets", "targets")];
      case "agents_offline":
        return [t("dashboard.actAgents"), () => navigate("targets", "agents")];
      case "endpoints_unhealthy":
      case "incidents":
        return [t("dashboard.actMonitoring"), () => navigate("monitoring")];
      default:
        return [t("dashboard.stepOpen"), () => navigate("vault", a.certId)];
    }
  };

  return (
    <>
      <RestartHint />
      <LocalhostHint />
      <CrlBaseCallout />
      <PageHeader
        icon={<LayoutDashboard />}
        title={t("app.dashboardStatus")}
        description={
          activeTenant ? (
            <>
              {activeTenant.name} · <code className="text-accent-ink">{activeTenant.slug}</code>
            </>
          ) : (
            t("dashboard.systemOverview")
          )
        }
      />

      <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] gap-6 items-start">
        <section aria-labelledby="needs-you" className={panel}>
          <div className={panelHead}>
            <h3 id="needs-you" className="font-semibold flex items-center gap-2">
              {t("dashboard.needsYou")}
              {items.length > 0 && (
                <span className="px-1.5 min-w-5 text-center rounded-full bg-rose-500/15 text-rose-700 dark:text-rose-300 text-xs tabular-nums">
                  {items.length}
                </span>
              )}
            </h3>
            {summary && (
              <p className="text-xs text-ink-faint tabular-nums">
                {t("dashboard.statLine", {
                  valid: summary.valid_certificates,
                  soon: summary.expiring_warning + summary.expiring_critical,
                })}
              </p>
            )}
          </div>
          {items.length === 0 ? (
            <div className="px-5 py-10 flex flex-col items-center text-center gap-1.5">
              <CheckCircle2 className="w-6 h-6 text-emerald-500" aria-hidden="true" />
              <p className="font-semibold">{t("dashboard.allGood")}</p>
              <p className="text-sm text-ink-muted max-w-md">{t("dashboard.allGoodHint")}</p>
            </div>
          ) : (
            <ul className="divide-y divide-line">
              {items.map((a, i) => {
                const [label, go] = action(a);
                return (
                  <li key={`${a.kind}-${a.certId ?? a.targetId ?? i}`} className="flex items-start gap-3 px-5 py-3">
                    <span
                      aria-hidden="true"
                      className={`mt-1.5 w-2 h-2 rounded-full shrink-0 ${a.severity === "bad" ? "bg-rose-500" : "bg-amber-500"}`}
                    />
                    <div className="min-w-0 flex-1 text-sm">
                      <div className="font-medium break-words">{attentionTitle(t, a)}</div>
                      {a.error && (
                        <div className="text-xs mt-0.5 text-ink-muted">
                          <ErrorText text={a.error} />
                        </div>
                      )}
                    </div>
                    <Button size="sm" onClick={go} className="shrink-0">
                      {label}
                    </Button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section aria-labelledby="expiring-next" className={panel}>
          <div className={panelHead}>
            <h3 id="expiring-next" className="font-semibold">
              {t("dashboard.expiringNext")}
            </h3>
            <button
              type="button"
              onClick={() => navigate("vault")}
              className="text-xs font-semibold text-accent-ink hover:underline cursor-pointer"
            >
              {t("dashboard.allCertificates")}
            </button>
          </div>
          {soonest.length === 0 ? (
            <p className="px-5 py-6 text-sm text-ink-muted">{t("dashboard.noCertificatesYet")}</p>
          ) : (
            <ul className="divide-y divide-line">
              {soonest.map((c) => (
                <li key={c.id}>
                  <button
                    type="button"
                    onClick={() => navigate("vault", c.id)}
                    className="w-full px-5 py-2.5 text-left hover:bg-raised cursor-pointer"
                  >
                    <span className="flex items-baseline justify-between gap-3 min-w-0">
                      <span className="font-medium text-sm break-words min-w-0">{c.name}</span>
                      <span className="font-mono text-xs text-ink-faint truncate min-w-0">{c.common_name}</span>
                    </span>
                    <Lifeline cert={c} targets={targets.filter((tg) => tg.assigned_cert_id === c.id)} />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {stepsDone < steps.length && (
        <section aria-labelledby="first-steps" className={`${panel} p-5 border-accent/30 bg-accent-soft`}>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 id="first-steps" className="font-semibold">
                <button
                  type="button"
                  onClick={toggleSteps}
                  aria-expanded={stepsOpen}
                  className="inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <ChevronDown
                    className={`w-4 h-4 transition-transform ${stepsOpen ? "" : "-rotate-90"}`}
                    aria-hidden="true"
                  />
                  {t("dashboard.firstSteps")}
                </button>
              </h3>
              <p className="text-xs text-ink-muted">{t("dashboard.firstStepsHint")}</p>
            </div>
            <span className="text-xs font-semibold text-accent-ink">
              {t("dashboard.stepsDone", { done: stepsDone - stepsSkipped, total: steps.length })}
              {stepsSkipped > 0 && ` · ${t("dashboard.stepsSkippedCount", { count: stepsSkipped })}`}
            </span>
          </div>
          <div
            className="mt-3 h-1.5 rounded-full bg-inset overflow-hidden"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={steps.length}
            aria-valuenow={stepsDone}
          >
            <div className="h-full bg-accent transition-all" style={{ width: `${(stepsDone / steps.length) * 100}%` }} />
          </div>
          {stepsOpen && (
            <div className="mt-4 grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-4 gap-4">
              {tracks.map((tr) => {
                const next = tr.steps.find((s) => !s.done && !s.skipped);
                return (
                  <div key={tr.id} className="min-w-0">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-muted mb-2">{tr.title}</h4>
                    <ol className="space-y-1.5">
                      {tr.steps.map((s) => (
                        <li
                          key={s.label}
                          className="flex items-center justify-between gap-3 px-3 py-2 rounded-lg bg-surface border border-line text-sm"
                        >
                          <span className="flex items-center gap-2.5 min-w-0">
                            {s.done ? (
                              <Check className="w-4 h-4 text-emerald-500 shrink-0" aria-hidden="true" />
                            ) : s.skipped ? (
                              <CircleSlash className="w-4 h-4 text-ink-faint shrink-0" aria-hidden="true" />
                            ) : (
                              <Circle className="w-4 h-4 text-ink-faint shrink-0" aria-hidden="true" />
                            )}
                            <span
                              className={`break-words ${s.done ? "line-through text-ink-faint" : s.skipped ? "italic text-ink-muted" : ""}`}
                            >
                              {s.label}
                              {s.skipped && (
                                <span className="ml-1.5 text-xs not-italic">({t("dashboard.stepSkipped")})</span>
                              )}
                            </span>
                          </span>
                          <span className="flex items-center gap-1 shrink-0">
                            {!s.done && (
                              <button
                                type="button"
                                onClick={() => setSkipped(tr.id, s.id, !s.skipped)}
                                aria-label={
                                  s.skipped
                                    ? t("dashboard.stepResume", { step: s.label })
                                    : t("dashboard.stepSkip", { step: s.label })
                                }
                                title={
                                  s.skipped
                                    ? t("dashboard.stepResume", { step: s.label })
                                    : t("dashboard.stepSkip", { step: s.label })
                                }
                                className="p-1.5 rounded-lg text-ink-muted hover:bg-raised cursor-pointer"
                              >
                                {s.skipped ? (
                                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                                ) : (
                                  <SkipForward className="w-3.5 h-3.5" aria-hidden="true" />
                                )}
                              </button>
                            )}
                            {s === next && (
                              <Button
                                variant="primary"
                                size="sm"
                                onClick={() => navigate("wizard", `${tr.id}/${tr.steps.indexOf(s)}`)}
                              >
                                {t("dashboard.stepOpen")}
                              </Button>
                            )}
                          </span>
                        </li>
                      ))}
                    </ol>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      )}

      <section aria-labelledby="recent-audit" className={panel}>
        <div className={panelHead}>
          <h3 id="recent-audit" className="font-semibold">
            {t("dashboard.recentAuditEvents")}
          </h3>
        </div>
        {audits.length === 0 ? (
          <p className="px-5 py-6 text-sm text-ink-muted">{t("dashboard.entriesSelectedContextYet")}</p>
        ) : (
          <ul className="divide-y divide-line text-xs">
            {audits.slice(0, 5).map((a) => (
              <li key={a.seq} className="flex flex-wrap items-baseline gap-x-4 gap-y-0.5 px-5 py-2">
                <span className="tabular-nums text-ink-faint w-36 shrink-0">{fmtTimestamp(a.occurred_at, lang).local}</span>
                <code className="font-semibold min-w-0 break-words">{a.action}</code>
                <span className="text-ink-muted">
                  {t("dashboard.by")} {a.actor}
                </span>
                <code className="ml-auto text-ink-faint" title={a.entry_hash}>
                  #{a.seq} · {a.entry_hash.slice(0, 12)}…
                </code>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
