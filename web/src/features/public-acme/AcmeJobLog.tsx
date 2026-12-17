import { useEffect, useRef, useState } from "react";
import { CheckCircle2, Loader2, XCircle, History } from "lucide-react";
import { apiRequest } from "../../api";
import { currentLang, useI18n, type MessageKey } from "../../i18n";

export interface AcmeJob {
  id: string;
  kind: "order" | "dns_test";
  subject: string;
  status: "running" | "ok" | "failed";
  steps: { at: string; code: string; args?: Record<string, string> }[];
  cert_id?: string;
  error?: string;
  started: string;
  finished?: string;
}

// Step codes from internal/acmeclient -> texts (literals so the i18n check recognizes them as used).
export const stepTexts: Record<string, MessageKey> = {
  directory: "publicAcme.stepDirectory",
  caa_ok: "publicAcme.stepCaaOk",
  cname_ok: "publicAcme.stepCnameOk",
  account: "publicAcme.stepAccount",
  order_created: "publicAcme.stepOrderCreated",
  txt_set: "publicAcme.stepTxtSet",
  propagation_wait: "publicAcme.stepPropagationWait",
  propagation_ok: "publicAcme.stepPropagationOk",
  challenge_triggered: "publicAcme.stepChallengeTriggered",
  validating: "publicAcme.stepValidating",
  validated: "publicAcme.stepValidated",
  finalized: "publicAcme.stepFinalized",
  issued: "publicAcme.stepIssued",
  cleanup: "publicAcme.stepCleanup",
  persist_found: "publicAcme.stepPersistFound",
  persist_hint: "publicAcme.stepPersistHint",
};

const time = (iso: string) => new Date(iso).toLocaleTimeString(currentLang());

/** Step history of an order or DNS test job; the error (with the CA's reason) is highlighted at the end. */
export function AcmeJobSteps({ job }: { job: AcmeJob }) {
  const { t } = useI18n();
  return (
    <div className="space-y-2 text-xs">
      <ol className="space-y-1" aria-live="polite">
        {job.steps.map((s, i) => (
          <li key={i} className="flex items-start gap-2 min-w-0">
            <span className="shrink-0 font-mono text-slate-500 dark:text-slate-400">{time(s.at)}</span>
            <span className="min-w-0 break-words">{stepTexts[s.code] ? t(stepTexts[s.code], s.args ?? {}) : s.code}</span>
          </li>
        ))}
      </ol>
      {job.status === "running" && (
        <div className="flex items-center gap-2 text-sky-700 dark:text-sky-300">
          <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" /> {t("publicAcme.jobRunning")}
        </div>
      )}
      {job.status === "ok" && (
        <div className="flex items-center gap-2 font-semibold text-emerald-700 dark:text-emerald-300">
          <CheckCircle2 className="w-4 h-4" aria-hidden="true" /> {t("publicAcme.jobOk")}
        </div>
      )}
      {job.status === "failed" && (
        <div role="alert" className="flex items-start gap-2 p-2.5 rounded-lg border border-rose-300 bg-rose-50 text-rose-900 dark:border-rose-500/40 dark:bg-rose-500/10 dark:text-rose-200">
          <XCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
          <span className="min-w-0 break-words">{job.error}</span>
        </div>
      )}
    </div>
  );
}

/** Polls a running job every 2 s and reports the end once to onFinish. */
export function useAcmeJob(jobId: string | null, onFinish?: (job: AcmeJob) => void) {
  const [job, setJob] = useState<AcmeJob | null>(null);
  const finish = useRef(onFinish);
  useEffect(() => {
    finish.current = onFinish;
  });
  useEffect(() => {
    if (!jobId) return;
    let stopped = false;
    let timer = 0;
    const poll = async () => {
      try {
        const j = await apiRequest<AcmeJob>(`/api/v1/acme-jobs/${jobId}`);
        if (stopped) return;
        setJob(j);
        if (j.status !== "running") {
          finish.current?.(j);
          return;
        }
      } catch {
        if (stopped) return; // temporary error: try again at the next tick
      }
      timer = window.setTimeout(poll, 2000);
    };
    void poll();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [jobId]);
  return jobId ? job : null;
}

/** Recent orders or DNS tests of the tenant (since the last restart), expandable with history. */
export function AcmeJobHistory({ kind, refreshKey }: { kind: AcmeJob["kind"]; refreshKey: number }) {
  const { t } = useI18n();
  const [jobs, setJobs] = useState<AcmeJob[]>([]);
  useEffect(() => {
    let stopped = false;
    apiRequest<AcmeJob[]>("/api/v1/acme-jobs")
      .then((all) => !stopped && setJobs(all.filter((j) => j.kind === kind)))
      .catch(() => undefined);
    return () => {
      stopped = true;
    };
  }, [kind, refreshKey]);
  const label = { running: t("publicAcme.jobRunning"), ok: t("publicAcme.jobOk"), failed: t("publicAcme.jobFailed") };
  const color = {
    running: "text-sky-700 dark:text-sky-300",
    ok: "text-emerald-700 dark:text-emerald-300",
    failed: "text-rose-700 dark:text-rose-300",
  };
  return (
    <div className="space-y-2">
      <h4 className="flex items-center gap-1.5 text-sm font-semibold">
        <History className="w-4 h-4" aria-hidden="true" /> {kind === "order" ? t("publicAcme.jobHistoryOrders") : t("publicAcme.jobHistoryTests")}
      </h4>
      {jobs.length === 0 ? (
        <p className="text-xs text-slate-500 dark:text-slate-400">{t("publicAcme.jobHistoryEmpty")}</p>
      ) : (
        <ul className="space-y-1.5">
          {jobs.map((j) => (
            <li key={j.id}>
              <details className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950">
                <summary className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-xs cursor-pointer">
                  <span className="font-mono text-slate-500 dark:text-slate-400">{new Date(j.started).toLocaleString(currentLang())}</span>
                  <span className="font-mono font-semibold break-all">{j.subject}</span>
                  <span className={`font-semibold ${color[j.status]}`}>{label[j.status]}</span>
                </summary>
                <div className="px-3 pb-3">
                  <AcmeJobSteps job={j} />
                </div>
              </details>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
