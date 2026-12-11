import { useCallback, useEffect, useState } from "react";
import { Download, RefreshCw, ScrollText, Trash2 } from "lucide-react";
import { apiRequest, asArray, type AppLogEntry, type AppLogResponse } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useI18n } from "../../../i18n";
import { triggerTextDownload } from "../../../lib/download";
import { fmtTimestamp } from "../../vault/CertInspectPanel";

const LEVEL_BADGE: Record<AppLogEntry["level"], string> = {
  error: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
  warn: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
  info: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
};

const inputCls =
  "min-w-0 px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs";

/** Central operational server log view for GlobalSuperAdmin & GlobalAuditor (separate from the tamper-evident audit chain). */
export function SystemLogsTab() {
  const { t, lang } = useI18n();
  const { sys, pushToast } = useApp();
  const confirm = useConfirm();

  const [level, setLevel] = useState("all");
  const [component, setComponent] = useState("all");
  const [query, setQuery] = useState("");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(false);
  const [entries, setEntries] = useState<AppLogEntry[]>([]);
  const [components, setComponents] = useState<string[]>([]);
  const [total, setTotal] = useState(0);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ limit: "300" });
      if (level !== "all") params.set("level", level);
      if (component !== "all") params.set("component", component);
      if (query.trim()) params.set("q", query.trim());
      const res = await apiRequest<AppLogResponse>(`/api/v1/system/logs?${params.toString()}`);
      setEntries(asArray(res.entries));
      setComponents(asArray(res.components));
      setTotal(res.total ?? 0);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [level, component, query, pushToast]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => void loadLogs(), 5000);
    return () => window.clearInterval(id);
  }, [autoRefresh, loadLogs]);

  async function handleClear() {
    const decision = await confirm({
      title: t("system.logsClearTitle"),
      message: t("system.logsClearConfirm"),
      confirmLabel: t("system.logsClearButton"),
    });
    if (!decision.ok) return;
    try {
      await apiRequest("/api/v1/system/logs/clear", { method: "POST" });
      pushToast("ok", t("system.logsClearedToast"));
      await loadLogs();
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  function handleDownload() {
    const lines = entries
      .map((e) => `${e.timestamp} [${e.level.toUpperCase()}] [${e.component}] ${e.message}`)
      .join("\n");
    triggerTextDownload("autocert-server.log", lines + "\n");
  }

  return (
    <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h3 className="text-lg font-bold flex items-center gap-2">
            <ScrollText className="w-5 h-5 text-sky-500 shrink-0" />
            <span>{t("system.logsTitle")}</span>
            <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
              {t("system.logsCountBadge", { shown: entries.length, total })}
            </span>
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t("system.logsSubtitle")}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-xs cursor-pointer select-none px-2.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-800">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="accent-sky-600"
            />
            <span>{t("system.logsAutoRefresh")}</span>
          </label>
          <button
            type="button"
            onClick={() => void loadLogs()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 disabled:opacity-50 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>{t("system.logsRefresh")}</span>
          </button>
          <button
            type="button"
            onClick={handleDownload}
            disabled={entries.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 disabled:opacity-40 text-xs font-semibold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("system.logsDownload")}</span>
          </button>
          {sys?.is_superadmin && (
            <button
              type="button"
              onClick={() => void handleClear()}
              disabled={entries.length === 0}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-rose-500/15 hover:bg-rose-500/25 text-rose-700 dark:text-rose-300 disabled:opacity-40 text-xs font-semibold cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{t("system.logsClearButton")}</span>
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
        <select
          aria-label={t("system.logsLevelFilter")}
          value={level}
          onChange={(e) => setLevel(e.target.value)}
          className={inputCls}
        >
          <option value="all">{t("system.logsLevelAll")}</option>
          <option value="info">{t("system.logsLevelInfo")}</option>
          <option value="warn">{t("system.logsLevelWarn")}</option>
          <option value="error">{t("system.logsLevelError")}</option>
        </select>
        <select
          aria-label={t("system.logsComponentFilter")}
          value={component}
          onChange={(e) => setComponent(e.target.value)}
          className={inputCls}
        >
          <option value="all">{t("system.logsComponentAll")}</option>
          {components.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <input
          type="search"
          aria-label={t("system.logsSearchPlaceholder")}
          placeholder={t("system.logsSearchPlaceholder")}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className={inputCls}
        />
      </div>

      {entries.length === 0 ? (
        <p className="text-xs text-slate-500 dark:text-slate-400 py-6 text-center">{t("system.logsEmpty")}</p>
      ) : (
        <ul className="divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800 max-h-[34rem] overflow-y-auto">
          {entries.map((e) => {
            const ts = fmtTimestamp(e.timestamp, lang);
            return (
              <li key={e.seq} className="px-3 py-2 text-xs flex flex-col sm:flex-row sm:items-start gap-1.5 sm:gap-3">
                <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                  <span className="font-mono text-[11px] text-slate-500" title={ts.utc}>
                    {ts.local}
                  </span>
                  <span className={`px-1.5 py-0.5 rounded border text-[10px] font-bold uppercase ${LEVEL_BADGE[e.level] ?? LEVEL_BADGE.info}`}>
                    {e.level}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                    {e.component}
                  </span>
                </div>
                <span className="min-w-0 font-mono break-words text-slate-800 dark:text-slate-200">{e.message}</span>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
