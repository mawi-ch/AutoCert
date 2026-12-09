import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";
import { Callout } from "./Callout";

/** Hinweis, solange gespeicherte Listener-Ports noch nicht gebunden sind (erst nach Neustart; in Docker zusätzlich compose anpassen). */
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
