import { useState } from "react";
import { BookOpen, KeyRound, PackagePlus, Puzzle } from "lucide-react";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { ModulesContext } from "./ModulesContext";
import { ManualInstallDialog } from "./ManualInstallDialog";
import { useModulesState } from "./useModulesState";
import { CatalogTab } from "./tabs/CatalogTab";
import { InstalledTab } from "./tabs/InstalledTab";
import { KeysTab } from "./tabs/KeysTab";
import { btn } from "./labels";

/** Install, review and approve extension modules (target systems and DNS providers) – GlobalSuperAdmin only. */
export function ModulesView() {
  const { t } = useI18n();
  const state = useModulesState();
  const [subTab, setSubTab] = useSubTab(["installed", "catalog", "keys"] as const);
  const [manualOpen, setManualOpen] = useState(false);
  const updates = state.catalog?.modules.filter((m) => m.status === "update_available").length ?? 0;

  return (
    <ModulesContext.Provider value={state}>
      <div className="space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1 basis-80">
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5 break-words">
              <Puzzle className="w-6 h-6 text-sky-500 shrink-0" aria-hidden="true" /> {t("system.modTitle")}
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 break-words">{t("system.modIntro")}</p>
          </div>
          <button
            type="button"
            onClick={() => setManualOpen(true)}
            className={`${btn} border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800`}
          >
            <PackagePlus className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modManualInstall")}
          </button>
        </div>

        <SubTabBar
          activeId={subTab}
          onChange={setSubTab}
          tabs={[
            {
              id: "installed",
              label: t("system.modTabInstalled"),
              count: state.mods.length,
              icon: <Puzzle className="w-3.5 h-3.5" aria-hidden="true" />,
            },
            {
              id: "catalog",
              label: updates > 0 ? t("system.modTabCatalogUpdates", { count: updates }) : t("system.modTabCatalog"),
              icon: <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />,
            },
            {
              id: "keys",
              label: t("system.modTabKeys"),
              count: state.keys.length,
              icon: <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />,
            },
          ]}
        />

        {subTab === "installed" && <InstalledTab />}
        {subTab === "catalog" && <CatalogTab />}
        {subTab === "keys" && <KeysTab />}

        <ManualInstallDialog open={manualOpen} onClose={() => setManualOpen(false)} />
      </div>
    </ModulesContext.Provider>
  );
}
