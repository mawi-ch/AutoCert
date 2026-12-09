import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Callout } from "../../components/Callout";
import { hostConfigured } from "./useOnboarding";

/** Warns as long as the server runs under "localhost": ACME, EAB and agent URLs would be useless for clients. */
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
