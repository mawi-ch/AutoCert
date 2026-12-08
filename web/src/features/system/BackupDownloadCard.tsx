import React, { useState } from "react";
import { Download } from "lucide-react";
import { downloadAuthorizedFile } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";
import { secretInputProps } from "../../lib/noAutofill";

const input = "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";

/** Komplett-Backup als eine mit Passwort verschlüsselte Datei; Wiederherstellung offline mit autocert-cli backup-restore. */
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
    <form onSubmit={download} className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 max-w-3xl">
      <h3 className="text-base font-bold flex items-center gap-2">
        <Download className="w-4 h-4 text-sky-500" aria-hidden="true" /> {t("system.backupDownloadTitle")}
      </h3>
      <p className="text-xs text-slate-500 dark:text-slate-400">{t("system.backupDownloadHint")}</p>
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
      <button type="submit" disabled={busy} className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer">
        {t("system.backupDownloadButton")}
      </button>
      <p className="text-[11px] text-slate-500 dark:text-slate-400 break-words">
        {t("system.backupRestoreHint")} <code className="font-mono">autocert-cli backup-restore autocert-backup.acbk /data</code>
      </p>
    </form>
  );
}
