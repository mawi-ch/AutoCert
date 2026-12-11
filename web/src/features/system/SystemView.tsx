import { useSubTab } from "../../app/useSubTab";
import { useI18n } from "../../i18n";
import { Database, Lock, Network, ScrollText, Settings } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useApp } from "../../app/AppContext";
import { SystemSecurityTab } from "./tabs/SystemSecurityTab";
import { SystemAccessTab } from "./tabs/SystemAccessTab";
import { SystemAuditTab } from "./tabs/SystemAuditTab";
import { SystemLogsTab } from "./tabs/SystemLogsTab";
import { FirewallMatrixView } from "../firewall/FirewallMatrixView";
import { useSystemState } from "./useSystemState";
import { SystemContext } from "./SystemContext";

export function SystemView() {
  const { t } = useI18n();
  const { audits, selectedTenantId, pushToast, fwHint, me } = useApp();
  const state = useSystemState();
  const {} = state;
  const isGlobal = me?.global_role === "GlobalSuperAdmin" || me?.global_role === "GlobalAuditor";
  const [sysSubTab, setSysSubTab] = useSubTab(["endpoints", "network", "security", "audit", "logs"] as const);

  return (
    <SystemContext.Provider value={state}>
      <div className="space-y-6">
        <div className="space-y-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
              <Database className="w-6 h-6 text-sky-500" /> {t("app.systemAudit")}
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">{t("system.centralManagement5Listener")}</p>
          </div>
          <SubTabBar
            activeId={sysSubTab}
            onChange={setSysSubTab}
            tabs={[
              {
                id: "endpoints",
                label: t("system.endpointsParameters"),
                icon: <Settings className="w-3.5 h-3.5" />,
              },
              {
                id: "network",
                label: t("system.tabNetwork") + (fwHint ? " !" : ""),
                icon: <Network className="w-3.5 h-3.5" />,
              },
              {
                id: "security",
                label: t("system.securityScheduler"),
                icon: <Lock className="w-3.5 h-3.5" />,
              },
              {
                id: "audit",
                label: t("system.auditLog"),
                count: audits.length,
                icon: <Database className="w-3.5 h-3.5" />,
              },
              ...(isGlobal
                ? [
                    {
                      id: "logs" as const,
                      label: t("system.serverLog"),
                      icon: <ScrollText className="w-3.5 h-3.5" />,
                    },
                  ]
                : []),
            ]}
          />
        </div>

        {/* SUB-TAB 2: SECURITY & SCHEDULER */}
        {sysSubTab === "security" && <SystemSecurityTab />}

        {/* SUB-TAB 1: ACCESS POINTS, IP ACLs & PARAMETERS */}
        {sysSubTab === "endpoints" && <SystemAccessTab />}

        {sysSubTab === "network" && <FirewallMatrixView tenantId={selectedTenantId} pushToast={pushToast} />}

        {sysSubTab === "audit" && <SystemAuditTab />}

        {sysSubTab === "logs" && isGlobal && <SystemLogsTab />}
      </div>
    </SystemContext.Provider>
  );
}
