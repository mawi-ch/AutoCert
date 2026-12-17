import { Network } from "lucide-react";
import { useI18n } from "../../i18n";
import { useApp } from "../../app/AppContext";
import { Button } from "../ui/Button";

/** Notice after changes to modules/ports: the firewall matrix must be reviewed and confirmed. */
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
      className="mx-3 sm:mx-6 mt-4 p-3.5 rounded-xl bg-warn/15 border-2 border-warn/40 text-ink flex flex-wrap items-center justify-between gap-3 text-xs shadow-sm"
    >
      <div className="flex items-center gap-2.5 min-w-0">
        <Network className="w-4 h-4 text-warn-ink shrink-0" aria-hidden="true" />
        <span className="min-w-0 break-words">
          <strong>{t("app.firewallMatrixReviewRequired")}</strong> {t("app.systemChangePleaseReview", { fwHint })}
        </span>
      </div>
      <div className="flex items-center gap-2">
        {!(activeTab === "system" && subTab === "network") && (
          <Button variant="secondary" size="sm" onClick={() => navigate("system", "network")}>
            {t("app.openFirewallMatrix")}
          </Button>
        )}
        <Button variant="primary" size="sm" onClick={acknowledge}>
          {t("app.acknowledge")}
        </Button>
      </div>
    </div>
  );
}
