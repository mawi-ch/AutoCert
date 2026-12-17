import React, { useState } from "react";
import { Archive } from "lucide-react";
import { apiRequest } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { useConfirm } from "../../components/ConfirmDialog";
import { triggerBlobDownload } from "../../lib/download";
import { secretInputProps } from "../../lib/noAutofill";
import { Button } from "../../components/ui/Button";
import { Section, formWidth } from "../../components/ui/Section";
import { fieldInput } from "../../components/ui/Steps";

interface ArchiveFile {
  entries: { seq: number; entry_hash: string }[];
}

/** Two steps: export old entries as a file, then remove exactly those entries – the second step proves the export. */
export function AuditArchiveCard() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { busy, setBusy, pushToast } = useApp();
  const [before, setBefore] = useState(() => new Date(Date.now() - 365 * 864e5).toISOString().slice(0, 10));
  const [exported, setExported] = useState<{ from: number; to: number; hash: string; count: number } | null>(null);
  const [current, setCurrent] = useState("");

  async function exportArchive() {
    setBusy(true);
    try {
      const file = await apiRequest<ArchiveFile>(`/api/v1/audit/archive?before=${encodeURIComponent(before)}`);
      const first = file.entries[0];
      const last = file.entries[file.entries.length - 1];
      triggerBlobDownload(new Blob([JSON.stringify(file, null, 2)], { type: "application/json" }), `autocert-audit-${first.seq}-${last.seq}.json`);
      setExported({ from: first.seq, to: last.seq, hash: last.entry_hash, count: file.entries.length });
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function removeArchived(e: React.FormEvent) {
    e.preventDefault();
    if (!exported) return;
    const decision = await confirm({
      title: t("system.auditArchiveRemoveTitle"),
      message: t("system.auditArchiveRemoveConfirm", { count: exported.count }),
      confirmLabel: t("system.auditArchiveRemoveButton"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest("/api/v1/audit/archive", {
        method: "POST",
        body: { up_to_seq: exported.to, entry_hash: exported.hash, current_password: current },
      });
      pushToast("ok", t("system.auditArchiveRemoved", { count: exported.count }));
      setExported(null);
      setCurrent("");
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
          <Archive className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("system.auditArchiveTitle")}
        </>
      }
      hint={t("system.auditArchiveHint")}
      className={formWidth}
    >
      <div className="flex flex-wrap items-end gap-3">
        <Field label={t("system.auditArchiveBefore")}>
          <input type="date" required value={before} onChange={(e) => setBefore(e.target.value)} className={fieldInput} />
        </Field>
        <Button onClick={exportArchive} disabled={busy || !before}>
          {t("system.auditArchiveExport")}
        </Button>
      </div>
      {exported && (
        <form onSubmit={removeArchived} className="space-y-3 pt-2 border-t border-line">
          <p role="note" className="p-2.5 rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-400/50 text-xs text-amber-900 dark:text-amber-100 break-words">
            {t("system.auditArchiveExported", { count: exported.count, from: exported.from, to: exported.to })}
          </p>
          <Field label={t("system.backupCurrentPassword")}>
            <input type="password" {...secretInputProps} required value={current} onChange={(e) => setCurrent(e.target.value)} className={fieldInput} />
          </Field>
          <div className="flex justify-end">
            <Button type="submit" disabled={busy} className="text-rose-600 dark:text-rose-400">
              {t("system.auditArchiveRemoveButton")}
            </Button>
          </div>
        </form>
      )}
    </Section>
  );
}
