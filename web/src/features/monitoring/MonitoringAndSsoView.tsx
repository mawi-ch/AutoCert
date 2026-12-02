import { useState } from "react";
import { Activity, Bell, KeyRound } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { Props, useMonitoringState } from "./useMonitoringState";
import { EndpointsTab } from "./tabs/EndpointsTab";
import { AlertsTab } from "./tabs/AlertsTab";
import { SsoTab } from "./tabs/SsoTab";
import { MonitoringContext } from "./MonitoringContext";

export function MonitoringAndSsoView(props: Props) {
  const { t } = useI18n();
  const state = useMonitoringState(props);
  const { isSuperAdmin, endpoints } = state;
  const [subTab, setSubTab] = useState<"endpoints" | "alerts" | "sso">("endpoints");

  return (
    <MonitoringContext.Provider value={state}>
      <div className="space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-lg font-bold">{t("monitoring.monitoringAlertingSso")}</h2>
            <p className="text-xs text-slate-600 dark:text-slate-400">{t("monitoring.liveTlsChecksIncident")}</p>
          </div>
          <SubTabBar
            activeId={subTab}
            onChange={setSubTab}
            tabs={[
              {
                id: "endpoints",
                label: t("monitoring.liveEndpointsIncidents"),
                count: endpoints.length,
                icon: <Activity className="w-3.5 h-3.5" />,
              },
              {
                id: "alerts",
                label: t("monitoring.alertChannelsTeamsPsa2"),
                icon: <Bell className="w-3.5 h-3.5" />,
              },
              {
                id: "sso",
                label: t("monitoring.activeDirectoryLdapsEntra"),
                icon: <KeyRound className="w-3.5 h-3.5" />,
                hidden: !isSuperAdmin,
              },
            ]}
          />
        </div>

        {/* ==================== 1. DAUERHAFTE ENDPUNKTE & INCIDENTS ==================== */}
        {subTab === "endpoints" && <EndpointsTab />}

        {/* ==================== 2. ALARMKANÄLE ==================== */}
        {subTab === "alerts" && <AlertsTab />}

        {/* ==================== 3. ACTIVE DIRECTORY & ENTRA ID (SSO) ==================== */}
        {subTab === "sso" && <SsoTab />}
      </div>
    </MonitoringContext.Provider>
  );
}
