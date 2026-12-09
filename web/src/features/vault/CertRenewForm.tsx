import { useState } from "react";
import { RefreshCw } from "lucide-react";
import { apiRequest, type CertItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useConfirm } from "../../components/ConfirmDialog";
import { currentLang, useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";

/** Erneuern mit denselben Werten; das alte Zertifikat wird optional nach n Tagen gesperrt (leer = nie). */
export function CertRenewForm({ cert }: { cert: CertItem }) {
  const { t } = useI18n();
  const can = useCan();
  const confirm = useConfirm();
  const { busy, setBusy, pushToast, navigate, loadTenantScopedData, selectedTenantId, token } = useApp();
  const [days, setDays] = useState("");
  const internal = (cert.source_type || "internal_ca") === "internal_ca";

  if (cert.renewed_by_id) {
    return (
      <p className="text-xs">
        {t("vault.renewedBy")}{" "}
        <button type="button" onClick={() => navigate("vault", cert.renewed_by_id)} className="underline text-sky-600 dark:text-sky-400 cursor-pointer">
          {t("vault.openSuccessor")}
        </button>
        {cert.revoke_at && cert.status !== "revoked" && ` · ${t("vault.revokeScheduled", { date: new Date(cert.revoke_at).toLocaleDateString(currentLang()) })}`}
      </p>
    );
  }
  if (!cert.renewable || !can("issue_cert")) return null;

  async function renew() {
    const decision = await confirm({
      title: t("vault.renewTitle"),
      message: days === "" ? t("vault.renewConfirmKeep", { cn: cert.common_name }) : t("vault.renewConfirmRevoke", { cn: cert.common_name, days }),
      confirmLabel: t("vault.renew"),
      danger: false,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      const out = await apiRequest<CertItem>(`/api/v1/certificates/${cert.id}/renew`, {
        method: "POST",
        body: { revoke_after_days: days === "" ? null : Number(days) },
      });
      pushToast("ok", t("vault.renewed"));
      void loadTenantScopedData(selectedTenantId, token);
      navigate("vault", out.id);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2">
      <div className="flex flex-wrap items-end gap-3">
        {internal && (
          <label className="block text-xs min-w-0">
            <span className="block text-slate-500 mb-1">{t("vault.revokeOldAfterDays")}</span>
            <input
              type="number"
              min={0}
              max={365}
              value={days}
              onChange={(e) => setDays(e.target.value)}
              placeholder={t("vault.revokeNever")}
              className="w-40 px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
            />
          </label>
        )}
        <button
          type="button"
          onClick={() => void renew()}
          disabled={busy}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.renew")}
        </button>
      </div>
      <p className="text-xs text-slate-500">{internal ? t("vault.renewHelpInternal") : t("vault.renewHelpPublic")}</p>
    </div>
  );
}
