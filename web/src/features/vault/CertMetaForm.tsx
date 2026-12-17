import { useEffect, useState, type FormEvent } from "react";
import {
  apiRequest,
  isAbortError,
  type ACMEAccountItem,
  type CertItem,
} from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";

const input =
  "w-full min-w-0 px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs";

/** Owner, notes and renew-before threshold of a certificate; editable with issue_cert, otherwise display only. */
export function CertMetaForm({
  cert,
  onSaved,
}: {
  cert: CertItem;
  onSaved: (c: CertItem) => void;
}) {
  const { t } = useI18n();
  const can = useCan();
  const {
    busy,
    setBusy,
    pushToast,
    loadTenantScopedData,
    selectedTenantId,
    token,
  } = useApp();
  const [owner, setOwner] = useState(cert.owner ?? "");
  const [notes, setNotes] = useState(cert.notes ?? "");
  const [renewBeforeDays, setRenewBeforeDays] = useState(
    String(cert.renew_before_days ?? 0),
  );
  const [fallback, setFallback] = useState(cert.fallback_acme_account_id ?? "");
  const [accounts, setAccounts] = useState<ACMEAccountItem[]>([]);
  const isPublic = cert.source_type === "public_acme";
  const canEdit = can("issue_cert");

  useEffect(() => {
    if (!isPublic || !canEdit) return;
    const ctrl = new AbortController();
    apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts", {
      signal: ctrl.signal,
    })
      .then(setAccounts)
      .catch((e: unknown) => {
        if (!isAbortError(e))
          pushToast("err", e instanceof Error ? e.message : String(e));
      });
    return () => ctrl.abort();
  }, [isPublic, canEdit, pushToast]);

  if (!canEdit) {
    if (!cert.owner && !cert.notes) return null;
    return (
      <div className="text-xs space-y-1 break-words">
        {cert.owner && (
          <div>
            <span className="text-slate-500">{t("vault.owner")}:</span>{" "}
            {cert.owner}
          </div>
        )}
        {cert.notes && <p className="whitespace-pre-wrap">{cert.notes}</p>}
      </div>
    );
  }

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const rbd = Math.max(0, Math.min(90, Number(renewBeforeDays) || 0));
      const out = await apiRequest<CertItem>(
        `/api/v1/certificates/${cert.id}`,
        {
          method: "PATCH",
          body: {
            owner,
            notes,
            renew_before_days: rbd,
            ...(isPublic ? { fallback_acme_account_id: fallback } : {}),
          },
        },
      );
      onSaved({
        ...cert,
        owner: out.owner,
        notes: out.notes,
        renew_before_days: out.renew_before_days ?? rbd,
        fallback_acme_account_id: out.fallback_acme_account_id,
      });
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
          <input
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            maxLength={200}
            className={input}
          />
        </label>
        <label className="block text-xs">
          <span className="text-slate-500">
            {t("vault.renewBeforeDaysLabel")}
          </span>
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
      {isPublic && (
        <label className="block text-xs">
          <span className="text-slate-500">
            {t("vault.fallbackAccountLabel")}
          </span>
          <select
            value={fallback}
            onChange={(e) => setFallback(e.target.value)}
            className={input}
          >
            <option value="">{t("vault.fallbackAccountNone")}</option>
            {accounts
              .filter((a) => a.id !== cert.acme_account_id)
              .map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
          </select>
        </label>
      )}
      <label className="block text-xs">
        <span className="text-slate-500">{t("vault.notes")}</span>
        <textarea
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          maxLength={2000}
          rows={3}
          className={input}
        />
      </label>
      <button
        type="submit"
        disabled={busy}
        className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
      >
        {t("vault.saveMeta")}
      </button>
    </form>
  );
}
