import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { hostConfigured } from "./useOnboarding";

/** Warnt, solange der Server unter "localhost" läuft: ACME-, EAB- und Agent-URLs wären für Clients unbrauchbar. */
export function LocalhostHint() {
  const { t } = useI18n();
  const { sys, navigate } = useApp();
  if (!sys?.base_domain || hostConfigured(sys.base_domain)) return null;
  return (
    <p role="note" className="p-3 rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-400/50 text-xs text-amber-900 dark:text-amber-100 break-words">
      {t("wizard.addressLocalhost")}{" "}
      {sys.is_superadmin && (
        <button type="button" onClick={() => navigate("wizard", "basic/0")} className="underline font-semibold cursor-pointer">
          {t("dashboard.stepAddress")}
        </button>
      )}
    </p>
  );
}
