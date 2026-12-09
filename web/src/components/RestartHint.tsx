import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";
import { Callout } from "./Callout";

/** Notice as long as saved listener ports are not bound yet (only after a restart; in Docker also adjust compose). */
export function RestartHint({ force = false }: { force?: boolean }) {
  const { t } = useI18n();
  const { sys } = useApp();
  if (!force && !sys?.restart_required) return null;
  return (
    <Callout tone="warning" title={t("system.restartRequiredTitle")}>
      {t("system.restartDockerHint")}
    </Callout>
  );
}
