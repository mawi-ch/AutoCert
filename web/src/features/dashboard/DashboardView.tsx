import { useState } from "react";
import {
  ChevronDown,
  Check,
  Circle,
  CircleSlash,
  Plus,
  RotateCcw,
  SkipForward,
} from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { RestartHint } from "../../components/RestartHint";
import { useOnboarding } from "../wizard/useOnboarding";
import { NewCertificateMenu } from "../../components/NewCertificateMenu";
import { LocalhostHint } from "../wizard/LocalhostHint";
import { CrlBaseCallout } from "../../components/CrlBaseCallout";
import { expiry, expiryClass, expiryText } from "../../lib/labels";

const card =
  "p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800";

function Stat({
  label,
  value,
  tone,
  onClick,
}: {
  label: string;
  value: number;
  tone: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`${card} text-left hover:border-sky-500/50 cursor-pointer`}
    >
      <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
        {label}
      </div>
      <div className={`text-3xl font-extrabold mt-2 tabular-nums ${tone}`}>
        {value}
      </div>
    </button>
  );
}

export function DashboardView() {
  const { t } = useI18n();
  const { navigate, tenants, selectedTenantId, summary, certs, audits } =
    useApp();
  const [stepsOpen, setStepsOpen] = useState(
    () => localStorage.getItem("autocert.firstStepsCollapsed") !== "1",
  );
  const toggleSteps = () => {
    localStorage.setItem("autocert.firstStepsCollapsed", stepsOpen ? "1" : "0");
    setStepsOpen(!stepsOpen);
  };
  // Die nächsten Abläufe: das, was im Betrieb täglich zählt.
  const soonest = certs
    .filter(
      (c) => c.status !== "revoked" && c.status !== "renewed" && c.not_after,
    )
    .sort((a, b) => a.not_after.localeCompare(b.not_after))
    .slice(0, 5);
  const activeTenant = tenants.find((x) => x.id === selectedTenantId);
  const { tracks, setSkipped } = useOnboarding();
  const steps = tracks.flatMap((tr) => tr.steps);
  const stepsDone = steps.filter((s) => s.done || s.skipped).length; // Balken: erledigt + übersprungen
  const stepsSkipped = steps.filter((s) => !s.done && s.skipped).length;

  return (
    <>
      <RestartHint />
      <LocalhostHint />
      <CrlBaseCallout />
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="min-w-0">
          <h2 className="text-2xl font-bold tracking-tight break-words">
            {activeTenant ? activeTenant.name : t("dashboard.systemOverview")}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400 break-words">
            {t("dashboard.activeTenant")}{" "}
            <code className="text-sky-500">{activeTenant?.slug}</code> ·{" "}
            {t("common.contact")} {activeTenant?.contact_email}
          </p>
        </div>
        <div className="flex flex-wrap gap-2.5">
          <button
            onClick={() => navigate("tenants")}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-sm font-medium cursor-pointer"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />{" "}
            {t("dashboard.newTenant")}
          </button>
          <NewCertificateMenu onImport={() => navigate("vault", "import")} />
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
        <Stat
          label={t("dashboard.validCertificates")}
          value={summary?.valid_certificates ?? 0}
          tone="text-emerald-500"
          onClick={() => navigate("vault")}
        />
        <Stat
          label={t("dashboard.expiringWarning21d")}
          value={summary?.expiring_warning ?? 0}
          tone="text-amber-400"
          onClick={() => navigate("vault", "expiring")}
        />
        <Stat
          label={t("dashboard.criticalMismatch")}
          value={summary?.expiring_critical ?? 0}
          tone="text-rose-500"
          onClick={() => navigate("vault", "expiring")}
        />
        <Stat
          label={t("dashboard.unhealthyTargets")}
          value={summary?.unhealthy_targets ?? 0}
          tone={summary?.unhealthy_targets ? "text-rose-500" : "text-slate-400"}
          onClick={() => navigate("monitoring")}
        />
      </div>

      {stepsDone < steps.length && (
        <section
          aria-labelledby="first-steps"
          className={`${card} border-sky-500/30 bg-sky-500/5 dark:bg-sky-500/5`}
        >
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
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("dashboard.firstStepsHint")}
              </p>
            </div>
            <span className="text-xs font-semibold text-sky-600 dark:text-sky-300">
              {t("dashboard.stepsDone", {
                done: stepsDone - stepsSkipped,
                total: steps.length,
              })}
              {stepsSkipped > 0 &&
                ` · ${t("dashboard.stepsSkippedCount", { count: stepsSkipped })}`}
            </span>
          </div>
          <div
            className="mt-3 h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden"
            role="progressbar"
            aria-valuemin={0}
            aria-valuemax={steps.length}
            aria-valuenow={stepsDone}
          >
            <div
              className="h-full bg-sky-500 transition-all"
              style={{ width: `${(stepsDone / steps.length) * 100}%` }}
            />
          </div>
          {stepsOpen && (
            <div className="mt-4 grid grid-cols-1 md:grid-cols-2 2xl:grid-cols-4 gap-4">
              {tracks.map((tr) => {
                const next = tr.steps.find((s) => !s.done && !s.skipped);
                return (
                  <div key={tr.id} className="min-w-0">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      {tr.title}
                    </h4>
                    <ol className="space-y-2">
                      {tr.steps.map((s) => (
                        <li
                          key={s.label}
                          className="flex items-center justify-between gap-3 px-3 py-2 rounded-xl bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800 text-sm"
                        >
                          <span className="flex items-center gap-2.5 min-w-0">
                            {s.done ? (
                              <Check
                                className="w-4 h-4 text-emerald-500 shrink-0"
                                aria-hidden="true"
                              />
                            ) : s.skipped ? (
                              <CircleSlash
                                className="w-4 h-4 text-slate-400 shrink-0"
                                aria-hidden="true"
                              />
                            ) : (
                              <Circle
                                className="w-4 h-4 text-slate-400 shrink-0"
                                aria-hidden="true"
                              />
                            )}
                            <span
                              className={`break-words ${s.done ? "line-through text-slate-400" : s.skipped ? "italic text-slate-500 dark:text-slate-400" : ""}`}
                            >
                              {s.label}
                              {s.skipped && (
                                <span className="ml-1.5 text-xs not-italic">
                                  ({t("dashboard.stepSkipped")})
                                </span>
                              )}
                            </span>
                          </span>
                          <span className="flex items-center gap-1 shrink-0">
                            {!s.done && (
                              <button
                                type="button"
                                onClick={() =>
                                  setSkipped(tr.id, s.id, !s.skipped)
                                }
                                aria-label={
                                  s.skipped
                                    ? t("dashboard.stepResume", {
                                        step: s.label,
                                      })
                                    : t("dashboard.stepSkip", { step: s.label })
                                }
                                title={
                                  s.skipped
                                    ? t("dashboard.stepResume", {
                                        step: s.label,
                                      })
                                    : t("dashboard.stepSkip", { step: s.label })
                                }
                                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer"
                              >
                                {s.skipped ? (
                                  <RotateCcw
                                    className="w-3.5 h-3.5"
                                    aria-hidden="true"
                                  />
                                ) : (
                                  <SkipForward
                                    className="w-3.5 h-3.5"
                                    aria-hidden="true"
                                  />
                                )}
                              </button>
                            )}
                            {s === next && (
                              <button
                                onClick={() =>
                                  navigate(
                                    "wizard",
                                    `${tr.id}/${tr.steps.indexOf(s)}`,
                                  )
                                }
                                className="shrink-0 px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                              >
                                {t("dashboard.stepOpen")}
                              </button>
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

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className={`${card} p-6 space-y-3`}>
          <h3 className="font-semibold text-base flex items-center justify-between gap-2">
            {t("dashboard.expiringNext")}
            <button
              type="button"
              onClick={() => navigate("vault")}
              className="text-xs font-semibold text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
            >
              {t("dashboard.allCertificates")}
            </button>
          </h3>
          {soonest.length === 0 ? (
            <p className="text-sm text-slate-500">
              {t("dashboard.noCertificatesYet")}
            </p>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              {soonest.map((c) => {
                const e = expiry(c.not_after);
                return (
                  <li key={c.id}>
                    <button
                      type="button"
                      onClick={() => navigate("vault", c.id)}
                      className="w-full py-2.5 flex items-center justify-between gap-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 rounded-lg px-1 cursor-pointer"
                    >
                      <span className="min-w-0">
                        <span className="block font-medium break-words">
                          {c.name}
                        </span>
                        <span className="block font-mono text-xs text-slate-500 [overflow-wrap:anywhere]">
                          {c.common_name}
                        </span>
                      </span>
                      <span
                        className={`shrink-0 text-xs ${expiryClass[e.level]}`}
                      >
                        {expiryText(t, e.days)}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        <section className={`${card} p-6 space-y-3`}>
          <h3 className="font-semibold text-base">
            {t("dashboard.recentAuditEvents")}
          </h3>
          {audits.length === 0 ? (
            <p className="text-sm text-slate-500">
              {t("dashboard.entriesSelectedContextYet")}
            </p>
          ) : (
            <ul className="space-y-2">
              {audits.slice(0, 5).map((a) => (
                <li
                  key={a.seq}
                  className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                >
                  <div className="min-w-0 break-words">
                    <span className="font-semibold text-sky-400 mr-2">
                      #{a.seq}
                    </span>
                    <code className="font-semibold">{a.action}</code>
                    <span className="text-slate-400 ml-2">
                      {t("dashboard.by")} {a.actor}
                    </span>
                  </div>
                  <code className="text-slate-500">
                    {a.entry_hash.slice(0, 12)}…
                  </code>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}
