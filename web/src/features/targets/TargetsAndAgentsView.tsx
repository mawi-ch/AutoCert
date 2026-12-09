import { useSubTab } from "../../app/useSubTab";
import { Bot, Server, ServerCog } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { Props, useTargetsState } from "./useTargetsState";
import { TargetsTab } from "./tabs/TargetsTab";
import { AgentsTab } from "./tabs/AgentsTab";
import { TargetsContext } from "./TargetsContext";

export function TargetsAndAgentsView(props: Props) {
  const { t } = useI18n();
  const state = useTargetsState(props);
  const { targets, agents } = state;
  const [subTab, setSubTab] = useSubTab(["targets", "agents"] as const);

  return (
    <TargetsContext.Provider value={state}>
      <div className="space-y-6">
        {/* Sub-navigation */}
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
            ]}
          />
        </div>

        {/* ==================== 1. TARGET SYSTEMS & ROLLOUT ==================== */}
        {subTab === "targets" && <TargetsTab />}

        {/* ==================== 2. AGENTS & SITE RELAY ==================== */}
        {subTab === "agents" && <AgentsTab />}
      </div>
    </TargetsContext.Provider>
  );
}
