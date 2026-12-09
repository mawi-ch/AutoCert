import { BookOpen } from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";

/** Hint below target and DNS forms: more systems come as modules; the superadmin gets a link to the catalog. */
export function ModuleCatalogHint() {
  const { t } = useI18n();
  const { me, navigate } = useApp();
  const isSuper = me?.global_role === "GlobalSuperAdmin";
  return (
    <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400 break-words">
      <span className="min-w-0">{isSuper ? t("system.modMissingSuper") : t("system.modMissing")}</span>
      {isSuper && (
        <button
          type="button"
          onClick={() => navigate("modules", "catalog")}
          className="inline-flex items-center gap-1 font-semibold text-sky-700 dark:text-sky-300 hover:underline cursor-pointer"
        >
          <BookOpen className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modOpenCatalog")}
        </button>
      )}
    </p>
  );
}
