import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Callout } from "../../components/Callout";
import { hostConfigured } from "./useOnboarding";

/** Warnt, solange der Server unter "localhost" läuft: ACME-, EAB- und Agent-URLs wären für Clients unbrauchbar. */
export function LocalhostHint() {
  const { t } = useI18n();
  const { sys, navigate } = useApp();
  if (!sys?.base_domain || hostConfigured(sys.base_domain)) return null;
  return (
    <Callout
      tone="warning"
      title={t("wizard.addressLocalhostTitle")}
      action={sys.is_superadmin ? { label: t("dashboard.stepAddress"), onClick: () => navigate("wizard", "basic/0") } : undefined}
    >
      {t("wizard.addressLocalhost")}
    </Callout>
  );
}
