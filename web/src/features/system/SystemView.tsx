import { useSubTab } from "../../app/useSubTab";
import { useI18n } from "../../i18n";
import { Database, Lock, Network } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useApp } from "../../app/AppContext";
import { SystemSecurityTab } from "./tabs/SystemSecurityTab";
import { SystemAccessTab } from "./tabs/SystemAccessTab";
import { SystemAuditTab } from "./tabs/SystemAuditTab";
import { useSystemState } from "./useSystemState";
import { SystemContext } from "./SystemContext";

export function SystemView() {
  const { t } = useI18n();
  const { audits } = useApp();
  const state = useSystemState();
  const {} = state;
  const [sysSubTab, setSysSubTab] = useSubTab(["endpoints", "security", "audit"] as const);

  return (
    <SystemContext.Provider value={state}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold">{t("system.systemEndpointsAudit")}</h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">{t("system.centralManagement5Listener")}</p>
          </div>
          <SubTabBar
            activeId={sysSubTab}
            onChange={setSysSubTab}
            tabs={[
              {
                id: "endpoints",
                label: `1. ${t("system.endpointsParameters")}`,
                icon: <Network className="w-3.5 h-3.5" />,
              },
              {
                id: "security",
                label: `2. ${t("system.securityScheduler")}`,
                icon: <Lock className="w-3.5 h-3.5" />,
              },
              {
                id: "audit",
                label: `3. ${t("system.auditLog")}`,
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

        {sysSubTab === "audit" && <SystemAuditTab />}
      </div>
    </SystemContext.Provider>
  );
}
