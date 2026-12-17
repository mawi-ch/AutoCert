import { useState } from "react";
import { useI18n } from "../../../i18n";
import { apiRequest } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { AuditArchiveCard } from "../AuditArchiveCard";

export function SystemAuditTab() {
  const { t } = useI18n();
  const { busy, setBusy, audits, pushToast, sys } = useApp();
  // Audit Verification & System Settings
  const [auditResult, setAuditResult] = useState<{ valid: boolean; verified_entries: number } | null>(null);
  async function handleVerifyAudit() {
    setBusy(true);
    try {
      const out = await apiRequest<{ valid: boolean; verified_entries: number }>("/api/v1/audit/verify");
      setAuditResult(out);
      pushToast("ok", t("system.sha256HashChain", { verified_entries: out.verified_entries }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-lg font-bold">{t("system.tamperEvidentSha256")}</h3>
            {auditResult && (
              <p className="text-xs text-emerald-400 mt-1">
                ✅ {t("system.cryptographicVerificationSucceeded")} {auditResult.verified_entries}{" "}
                {t("system.chainedEntriesVerified")}
              </p>
            )}
          </div>
          <button
            onClick={handleVerifyAudit}
            disabled={busy}
            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
          >
            {t("system.verifyHashChain")}
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-slate-400 border-b border-slate-800">
                <th className="py-2">{t("system.auditSeq")}</th>
                <th className="py-2">{t("system.timestampUtc")}</th>
                <th className="py-2">{t("system.actor")}</th>
                <th className="py-2">{t("common.action")}</th>
                <th className="py-2">{t("system.resource")}</th>
                <th className="py-2">{t("system.auditEntryHash")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {audits.map((a) => (
                <tr key={a.seq}>
                  <td className="py-2.5 font-mono text-sky-400">#{a.seq}</td>
                  <td className="py-2.5">{(a.occurred_at || "").slice(0, 19).replace("T", " ")}</td>
                  <td className="py-2.5 font-medium">{a.actor}</td>
                  <td className="py-2.5 font-mono">{a.action}</td>
                  <td className="py-2.5">
                    {a.resource_type}:{a.resource_id.slice(0, 10)}
                  </td>
                  <td className="py-2.5 font-mono text-slate-500">{a.entry_hash.slice(0, 20)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      {sys?.is_superadmin && <AuditArchiveCard />}
    </>
  );
}
