import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";
import { crlBaseConfigured } from "../features/wizard/useOnboarding";
import { Callout } from "./Callout";

/** Warns as long as the revocation list URL points to localhost: it is fixed in every newly issued certificate. */
export function CrlBaseCallout() {
  const { t } = useI18n();
  const { sys, sysSettings, navigate } = useApp();
  if (
    !sysSettings?.internal_pki_enabled ||
    crlBaseConfigured(sysSettings.public_crl_base_url)
  )
    return null;
  return (
    <Callout
      tone="danger"
      title={t("pki.crlBaseLocalhostTitle")}
      action={
        sys?.is_superadmin
          ? {
              label: t("pki.crlBaseSetNow"),
              onClick: () => navigate("wizard", "basic/1"),
            }
          : undefined
      }
    >
      {t("pki.crlBaseLocalhostWarning")}
    </Callout>
  );
}
