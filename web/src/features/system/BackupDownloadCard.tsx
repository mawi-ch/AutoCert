import React, { useState } from "react";
import { Download } from "lucide-react";
import { downloadAuthorizedFile } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { PasswordConfirmFields } from "../../components/PasswordConfirmFields";
import { secretInputProps } from "../../lib/noAutofill";
import { Button } from "../../components/ui/Button";
import { Section } from "../../components/ui/Section";
import { fieldInput } from "../../components/ui/Steps";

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
    <Section
      title={
        <>
          <Download className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("system.backupDownloadTitle")}
        </>
      }
      hint={t("system.backupDownloadHint")}
    >
      <form onSubmit={download} className="space-y-3">
        <p role="note" className="p-2.5 rounded-lg bg-warn/15 border border-warn/50 text-xs text-warn-ink">
          {t("system.backupPasswordWarning")}
        </p>
        <div className="text-xs font-medium">
          <span className="block mb-1">{t("system.backupPassword")}</span>
          <PasswordConfirmFields minLength={12} placeholder={t("system.backupPassword")} value={password} onChange={setPassword} className={fieldInput} />
        </div>
        <div className="grid gap-2 md:grid-cols-2">
          <Field label={t("system.backupCurrentPassword")}>
          <input type="password" {...secretInputProps} required value={current} onChange={(e) => setCurrent(e.target.value)} className={fieldInput} />
        </Field>
        </div>
        <div className="flex justify-end">
          <Button variant="primary" type="submit" disabled={busy}>
            {t("system.backupDownloadButton")}
          </Button>
        </div>
        <p className="text-[11px] text-ink-muted break-words">
          {t("system.backupRestoreHint")} <code className="font-mono">autocert-cli backup-restore autocert-backup.acbk /data</code>
        </p>
      </form>
    </Section>
  );
}
