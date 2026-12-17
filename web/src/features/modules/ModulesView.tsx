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
import { PageHeader } from "../../components/ui/PageHeader";
import { Button } from "../../components/ui/Button";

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
        <PageHeader
          icon={<Puzzle />}
          title={t("system.modTitle")}
          description={t("system.modIntro")}
          actions={
            <Button size="sm" onClick={() => setManualOpen(true)}>
              <PackagePlus className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modManualInstall")}
            </Button>
          }
        />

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
