import { useApp } from "../app/AppContext";
import { useI18n } from "../i18n";

/** Hinweis, solange gespeicherte Listener-Ports noch nicht gebunden sind (erst nach Neustart; in Docker zusätzlich compose anpassen). */
export function RestartHint({ force = false }: { force?: boolean }) {
  const { t } = useI18n();
  const { sys } = useApp();
  if (!force && !sys?.restart_required) return null;
  return (
    <div role="status" className="p-3 rounded-xl border border-amber-400/60 bg-amber-50 dark:bg-amber-500/10 text-xs text-amber-900 dark:text-amber-100">
      {t("system.restartDockerHint")}
    </div>
  );
}
