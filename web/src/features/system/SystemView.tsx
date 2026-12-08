import { useSubTab } from "../../app/useSubTab";
import { useI18n } from "../../i18n";
import { Database, Lock, Network, Settings } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useApp } from "../../app/AppContext";
import { SystemSecurityTab } from "./tabs/SystemSecurityTab";
import { SystemAccessTab } from "./tabs/SystemAccessTab";
import { SystemAuditTab } from "./tabs/SystemAuditTab";
import { FirewallMatrixView } from "../firewall/FirewallMatrixView";
import { useSystemState } from "./useSystemState";
import { SystemContext } from "./SystemContext";

export function SystemView() {
  const { t } = useI18n();
  const { audits, selectedTenantId, pushToast, fwHint } = useApp();
  const state = useSystemState();
  const {} = state;
  const [sysSubTab, setSysSubTab] = useSubTab(["endpoints", "network", "security", "audit"] as const);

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
            ]}
          />
        </div>

        {/* SUB-TAB 2: SICHERHEIT & SCHEDULER */}
        {sysSubTab === "security" && <SystemSecurityTab />}

        {/* SUB-TAB 1: ZUGANGSPUNKTE, IP-ACLs & PARAMETER */}
        {sysSubTab === "endpoints" && <SystemAccessTab />}

        {sysSubTab === "network" && <FirewallMatrixView tenantId={selectedTenantId} pushToast={pushToast} />}

        {sysSubTab === "audit" && <SystemAuditTab />}
      </div>
    </SystemContext.Provider>
  );
}
