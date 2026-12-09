import { apiRequest, asArray } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useVaultCtx } from "../VaultContext";

export function VaultEabTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { pushToast, setBusy, eabList, loadExtras } = useVaultCtx();
  async function handleRevokeEAB(id: string) {
    const desc = eabList.find((e) => e.id === id)?.description ?? id;
    const decision = await confirm({
      title: t("vault.revokeEabToken"),
      message: t("vault.clientsUsingTokenLonger", { desc }),
      confirmLabel: t("vault.revoke"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/acme/eab/${id}`, { method: "DELETE" });
      pushToast("ok", t("vault.eabTokenRevoked"));
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <h3 className="text-base font-bold mb-3">
          {t("vault.issuedInternalAcmeEab", { count: eabList.length })}
        </h3>
        {eabList.length === 0 ? (
          <p className="text-sm text-slate-500">{t("vault.eabTokensCreatedYet")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <th className="py-2">{t("vault.description")}</th>
                  <th className="py-2">KID</th>
                  <th className="py-2">{t("vault.allowedFqdns")}</th>
                  <th className="py-2">{t("common.status")}</th>
                  <th className="py-2">{t("common.action")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {eabList.map((e) => (
                  <tr key={e.id}>
                    <td className="py-3 font-medium">{e.description}</td>
                    <td className="py-3 font-mono text-xs text-sky-600 dark:text-sky-400">{e.kid}</td>
                    <td className="py-3 font-mono text-xs">{asArray(e.allowed_domains).join(", ")}</td>
                    <td className="py-3">
                      <span
                        className={`px-2 py-0.5 text-xs font-semibold rounded-full ${
                          e.revoked
                            ? "bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300"
                            : "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                        }`}
                      >
                        {e.revoked ? t("vault.eabRevoked") : t("vault.eabActive")}
                      </span>
                    </td>
                    <td className="py-3">
                      {!e.revoked && can("manage_pki") && (
                        <button
                          onClick={() => handleRevokeEAB(e.id)}
                          className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 text-rose-600 dark:text-rose-300 text-xs font-semibold cursor-pointer"
                        >
                          {t("vault.revoke")}
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
