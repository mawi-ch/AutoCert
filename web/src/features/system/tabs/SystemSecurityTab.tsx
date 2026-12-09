import { useI18n } from "../../../i18n";
import { Lock, Unlock, Clock } from "lucide-react";
import { useConfirm } from "../../../components/ConfirmDialog";
import { apiRequest, asArray, type Tenant, type SchedulerStatusItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useSystemCtx } from "../SystemContext";
import { BackupDownloadCard } from "../BackupDownloadCard";

export function SystemSecurityTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { token, sys, setSys, busy, setBusy, setTenants, selectedTenantId, pushToast, loadTenantScopedData } = useApp();
  const { schedStatus, setSchedStatus } = useSystemCtx();
  async function handleToggleEncryption(nextEnabled: boolean) {
    if (!nextEnabled) {
      const decision = await confirm({
        title: t("system.disableFieldEncryption"),
        message: t("system.privateKeysTenantKeys"),
        confirmLabel: t("system.switchPlaintext"),
        requireText: t("system.plaintextConfirmWord"),
      });
      if (!decision.ok) return;
    }
    setBusy(true);
    try {
      const out = await apiRequest<{ db_encryption_enabled: boolean; migrated_secrets: number }>(
        "/api/v1/system/encryption",
        { method: "POST", body: { enabled: nextEnabled } }
      );
      setSys((prev) => (prev ? { ...prev, db_encryption_enabled: out.db_encryption_enabled } : prev));
      const updatedTenants = asArray(await apiRequest<Tenant[]>("/api/v1/tenants"));
      setTenants(updatedTenants);
      pushToast(
        "ok",
        out.db_encryption_enabled
          ? t("system.encryptionEnabledToast", { count: out.migrated_secrets })
          : t("system.encryptionDisabledToast", { count: out.migrated_secrets })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleRunSchedulerNow() {
    setBusy(true);
    try {
      const out = await apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/run", { method: "POST" });
      setSchedStatus(out);
      pushToast(
        "ok",
        t("system.schedulerRunCompletedProbes", {
          last_probes_count: out.last_probes_count,
          last_renewed_count: out.last_renewed_count,
          last_crls_count: out.last_crls_count,
        })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {schedStatus && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Clock className="w-4 h-4 text-sky-500" />
              {t("system.automatedBackgroundScheduler")}
              <span className="px-2 py-0.5 rounded-full text-[11px] bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                {t("system.everyMin", { interval_minutes: schedStatus.interval_minutes })}
              </span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">{t("system.automaticallyRunsLiveTls")}</p>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300 pt-1">
              {t("system.runs")} {schedStatus.run_count} {t("system.probes")} {schedStatus.last_probes_count}{" "}
              {t("system.renewals")} {schedStatus.last_renewed_count} · CRLs: {schedStatus.last_crls_count}
              {schedStatus.last_run_at
                ? ` · ${t("system.lastRun")} ${schedStatus.last_run_at.slice(0, 19).replace("T", " ")} UTC`
                : ""}
            </div>
          </div>
          <button
            type="button"
            onClick={handleRunSchedulerNow}
            disabled={busy || !sys?.is_superadmin}
            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
          >
            {t("system.runSchedulerNow")}
          </button>
        </div>
      )}
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-6">
        <div className="max-w-2xl space-y-1.5">
          <div className="flex items-center gap-2.5">
            {sys?.db_encryption_enabled ? (
              <Lock className="w-5 h-5 text-sky-400" />
            ) : (
              <Unlock className="w-5 h-5 text-amber-400" />
            )}
            <h3 className="text-lg font-bold">
              {t("system.dbFieldEncryption")}{" "}
              {sys?.db_encryption_enabled ? t("system.aes256GcmEnvelope") : t("system.offPlaintextDb")}
            </h3>
          </div>
          <p className="text-xs text-slate-400 leading-relaxed">{t("system.controlsWhetherPrivateKeys")}</p>
        </div>

        <div className="flex gap-3">
          <button
            onClick={() => handleToggleEncryption(true)}
            disabled={busy || sys?.db_encryption_enabled === true}
            className="px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
          >
            {t("system.enableEncryptionAes256")}
          </button>
          <button
            onClick={() => handleToggleEncryption(false)}
            disabled={busy || sys?.db_encryption_enabled === false}
            className="px-4 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
          >
            {t("system.disableEncryptionPlaintext")}
          </button>
        </div>
      </div>
      {sys?.is_superadmin && <BackupDownloadCard />}
    </>
  );
}
