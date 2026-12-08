import { Network } from "lucide-react";
import { useI18n } from "../../i18n";
import { useApp } from "../../app/AppContext";

/** Hinweis nach Änderungen an Modulen/Ports: die Firewall-Matrix muss geprüft und bestätigt werden. */
export function FirewallHintBanner() {
  const { t } = useI18n();
  const { fwHint, setFwHint, activeTab, subTab, navigate } = useApp();
  if (!fwHint) return null;

  const acknowledge = () => {
    localStorage.removeItem("autocert_fw_ack_reason");
    setFwHint(null);
  };

  return (
    <div
      role="alert"
      className="mx-3 sm:mx-6 mt-4 p-3.5 rounded-xl bg-amber-100 dark:bg-amber-950/70 border-2 border-amber-500 text-slate-900 dark:text-amber-100 flex flex-wrap items-center justify-between gap-3 text-xs shadow-sm"
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <Network className="w-4 h-4 text-amber-700 dark:text-amber-300 shrink-0" aria-hidden="true" />
        <span className="min-w-0 break-words">
          <strong>{t("app.firewallMatrixReviewRequired")}</strong> {t("app.systemChangePleaseReview", { fwHint })}
        </span>
      </div>
      <div className="flex items-center gap-2">
        {!(activeTab === "system" && subTab === "network") && (
          <button
            onClick={() => navigate("system", "network")}
            className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 text-white font-semibold cursor-pointer"
          >
            {t("app.openFirewallMatrix")}
          </button>
        )}
        <button
          onClick={acknowledge}
          className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
        >
          {t("app.acknowledge")}
        </button>
      </div>
    </div>
  );
}
