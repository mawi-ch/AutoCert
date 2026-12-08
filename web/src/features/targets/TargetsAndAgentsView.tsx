import { useSubTab } from "../../app/useSubTab";
import { Bot, Search, Server, ServerCog } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { Props, useTargetsState } from "./useTargetsState";
import { TargetsTab } from "./tabs/TargetsTab";
import { AgentsTab } from "./tabs/AgentsTab";
import { ScannerTab } from "./tabs/ScannerTab";
import { TargetsContext } from "./TargetsContext";

export function TargetsAndAgentsView(props: Props) {
  const { t } = useI18n();
  const can = useCan();
  const state = useTargetsState(props);
  const { targets, agents } = state;
  const [subTab, setSubTab] = useSubTab(["targets", "agents", "scanner"] as const);

  return (
    <TargetsContext.Provider value={state}>
      <div className="space-y-6">
        {/* Unter-Navigation */}
        <div className="space-y-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
              <ServerCog className="w-6 h-6 text-sky-500" /> {t("common.rolloutAgents")}
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">{t("targets.targetConnectorsZeroInbound")}</p>
          </div>
          <SubTabBar
            activeId={subTab}
            onChange={setSubTab}
            tabs={[
              {
                id: "targets",
                label: t("targets.targetsRollout"),
                count: targets.length,
                icon: <Server className="w-3.5 h-3.5" />,
              },
              {
                id: "agents",
                label: t("targets.agentsSiteRelay"),
                count: agents.length,
                icon: <Bot className="w-3.5 h-3.5" />,
              },
              {
                id: "scanner",
                label: t("targets.liveTlsScanner"),
                icon: <Search className="w-3.5 h-3.5" />,
                // Der Scanner lässt den Server beliebige Hosts anwählen und erfordert die Berechtigung "probe".
                hidden: !can("probe"),
              },
            ]}
          />
        </div>

        {/* ==================== 1. ZIELSYSTEME & ROLLOUT ==================== */}
        {subTab === "targets" && <TargetsTab />}

        {/* ==================== 2. AGENTEN & SITE-RELAY ==================== */}
        {subTab === "agents" && <AgentsTab />}

        {/* ==================== 3. LIVE-TLS SCANNER ==================== */}
        {subTab === "scanner" && <ScannerTab />}
      </div>
    </TargetsContext.Provider>
  );
}
