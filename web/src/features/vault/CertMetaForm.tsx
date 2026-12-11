import { useState, type FormEvent } from "react";
import { apiRequest, type CertItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";

const input = "w-full min-w-0 px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs";

/** Owner, notes and renew-before threshold of a certificate; editable with issue_cert, otherwise display only. */
export function CertMetaForm({ cert, onSaved }: { cert: CertItem; onSaved: (c: CertItem) => void }) {
  const { t } = useI18n();
  const can = useCan();
  const { busy, setBusy, pushToast, loadTenantScopedData, selectedTenantId, token } = useApp();
  const [owner, setOwner] = useState(cert.owner ?? "");
  const [notes, setNotes] = useState(cert.notes ?? "");
  const [renewBeforeDays, setRenewBeforeDays] = useState(String(cert.renew_before_days ?? 0));

  if (!can("issue_cert")) {
    if (!cert.owner && !cert.notes) return null;
    return (
      <div className="text-xs space-y-1 break-words">
        {cert.owner && <div><span className="text-slate-500">{t("vault.owner")}:</span> {cert.owner}</div>}
        {cert.notes && <p className="whitespace-pre-wrap">{cert.notes}</p>}
      </div>
    );
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const rbd = Math.max(0, Math.min(90, Number(renewBeforeDays) || 0));
      const out = await apiRequest<CertItem>(`/api/v1/certificates/${cert.id}`, {
        method: "PATCH",
        body: { owner, notes, renew_before_days: rbd },
      });
      onSaved({ ...cert, owner: out.owner, notes: out.notes, renew_before_days: out.renew_before_days ?? rbd });
      pushToast("ok", t("vault.metaSaved"));
      void loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} className="space-y-2">
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        <label className="sm:col-span-2 block text-xs">
          <span className="text-slate-500">{t("vault.owner")}</span>
          <input value={owner} onChange={(e) => setOwner(e.target.value)} maxLength={200} className={input} />
        </label>
        <label className="block text-xs">
          <span className="text-slate-500">{t("vault.renewBeforeDaysLabel")}</span>
          <input
            type="number"
            min={0}
            max={90}
            value={renewBeforeDays}
            onChange={(e) => setRenewBeforeDays(e.target.value)}
            className={input}
          />
        </label>
      </div>
      <label className="block text-xs">
        <span className="text-slate-500">{t("vault.notes")}</span>
        <textarea value={notes} onChange={(e) => setNotes(e.target.value)} maxLength={2000} rows={3} className={input} />
      </label>
      <button type="submit" disabled={busy} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer">
        {t("vault.saveMeta")}
      </button>
    </form>
  );
}
