import React, { useState } from "react";
import { Download } from "lucide-react";
import { downloadAuthorizedFile } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";
import { secretInputProps } from "../../lib/noAutofill";

const input = "w-full min-w-0 px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm";

/** Full backup as one password-encrypted file; restore offline with autocert-cli backup-restore. */
export function BackupDownloadCard() {
  const { t } = useI18n();
  const { busy, setBusy, pushToast } = useApp();
  const [password, setPassword] = useState("");
  const [current, setCurrent] = useState("");

  async function download(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const day = new Date().toISOString().slice(0, 10);
      await downloadAuthorizedFile("/api/v1/system/backup/download", `autocert-backup-${day}.acbk`, { password, current_password: current });
      setPassword("");
      setCurrent("");
      pushToast("ok", t("system.backupDownloaded"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={download} className="p-6 rounded-xl bg-surface border border-line space-y-3 max-w-3xl">
      <h3 className="text-base font-bold flex items-center gap-2">
        <Download className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("system.backupDownloadTitle")}
      </h3>
      <p className="text-xs text-ink-muted">{t("system.backupDownloadHint")}</p>
      <p role="note" className="p-2.5 rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-400/50 text-xs text-amber-900 dark:text-amber-100">
        {t("system.backupPasswordWarning")}
      </p>
      <div className="text-xs font-medium">
        <span className="block mb-1">{t("system.backupPassword")}</span>
        <PasswordConfirmFields minLength={12} placeholder={t("system.backupPassword")} value={password} onChange={setPassword} className={input} />
      </div>
      <Field label={t("system.backupCurrentPassword")}>
        <input type="password" {...secretInputProps} required value={current} onChange={(e) => setCurrent(e.target.value)} className={input} />
      </Field>
      <button type="submit" disabled={busy} className="px-4 py-2 rounded-lg bg-accent hover:bg-accent-hover text-white text-sm font-semibold cursor-pointer">
        {t("system.backupDownloadButton")}
      </button>
      <p className="text-[11px] text-ink-muted break-words">
        {t("system.backupRestoreHint")} <code className="font-mono">autocert-cli backup-restore autocert-backup.acbk /data</code>
      </p>
    </form>
  );
}
