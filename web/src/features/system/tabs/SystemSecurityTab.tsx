import { useI18n } from "../../../i18n";
import { Lock, Unlock, Clock } from "lucide-react";
import { useConfirm } from "../../../components/ConfirmDialog";
import { apiRequest, asArray, type Tenant, type SchedulerStatusItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useSystemCtx } from "../SystemContext";
import { BackupDownloadCard } from "../BackupDownloadCard";
import { AgentReleaseCard } from "../AgentReleaseCard";
import { Button } from "../../../components/ui/Button";
import { Section } from "../../../components/ui/Section";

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
    <div className="space-y-4">
      {schedStatus && (
        <Section
          title={
            <>
              <Clock className="w-4 h-4 text-accent-ink" aria-hidden="true" />
              {t("system.automatedBackgroundScheduler")}
              <span className="px-2 py-0.5 rounded-full text-[11px] font-normal bg-raised text-ink-muted">
                {t("system.everyMin", { interval_minutes: schedStatus.interval_minutes })}
              </span>
            </>
          }
          hint={t("system.automaticallyRunsLiveTls")}
          action={
            <Button size="sm" onClick={handleRunSchedulerNow} disabled={busy || !sys?.is_superadmin}>
              {t("system.runSchedulerNow")}
            </Button>
          }
        >
          <p className="text-xs text-ink-muted tabular-nums">
            {t("system.runs")} {schedStatus.run_count} {t("system.probes")} {schedStatus.last_probes_count}{" "}
            {t("system.renewals")} {schedStatus.last_renewed_count} · CRLs: {schedStatus.last_crls_count}
            {schedStatus.last_run_at
              ? ` · ${t("system.lastRun")} ${schedStatus.last_run_at.slice(0, 19).replace("T", " ")} UTC`
              : ""}
          </p>
        </Section>
      )}
      <Section
        title={
          <>
            {sys?.db_encryption_enabled ? (
              <Lock className="w-4 h-4 text-accent-ink" aria-hidden="true" />
            ) : (
              <Unlock className="w-4 h-4 text-warn-ink" aria-hidden="true" />
            )}
            {t("system.dbFieldEncryption")}{" "}
            {sys?.db_encryption_enabled ? t("system.aes256GcmEnvelope") : t("system.offPlaintextDb")}
          </>
        }
        action={
          sys?.db_encryption_enabled ? (
            <Button size="sm" onClick={() => handleToggleEncryption(false)} disabled={busy}>
              {t("system.disableEncryptionPlaintext")}
            </Button>
          ) : (
            <Button variant="primary" size="sm" onClick={() => handleToggleEncryption(true)} disabled={busy || !sys}>
              {t("system.enableEncryptionAes256")}
            </Button>
          )
        }
      >
        <p className="text-xs text-ink-muted">{t("system.controlsWhetherPrivateKeys")}</p>
      </Section>
      {sys?.is_superadmin && <BackupDownloadCard />}
      {sys?.is_superadmin && <AgentReleaseCard />}
    </div>
  );
}
