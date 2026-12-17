import { useSubTab } from "../../app/useSubTab";
import { Activity, Bell, Search } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { Props, useMonitoringState } from "./useMonitoringState";
import { EndpointsTab } from "./tabs/EndpointsTab";
import { AlertsTab } from "./tabs/AlertsTab";
import { ProbeTab } from "./tabs/ProbeTab";
import { useCan } from "../../lib/permissions";
import { MonitoringContext } from "./MonitoringContext";
import { PageHeader } from "../../components/ui/PageHeader";

export function MonitoringAndSsoView(props: Props) {
  const { t } = useI18n();
  const can = useCan();
  const state = useMonitoringState(props);
  const { endpoints } = state;
  const [subTab, setSubTab] = useSubTab(["endpoints", "alerts", "probe"] as const);

  return (
    <MonitoringContext.Provider value={state}>
      <div className="space-y-6">
        <div className="space-y-4">
          <PageHeader icon={<Activity />} title={t("monitoring.monitoringAlerting")} description={t("monitoring.liveTlsChecksIncident")} />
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
                id: "probe",
                label: t("targets.liveTlsScanner"),
                icon: <Search className="w-3.5 h-3.5" />,
                // The one-off check lets the server connect to arbitrary hosts and requires the "probe" permission.
                hidden: !can("probe"),
              },
            ]}
          />
        </div>

        {/* ==================== 1. PERSISTENT ENDPOINTS & INCIDENTS ==================== */}
        {subTab === "endpoints" && <EndpointsTab />}

        {/* ==================== 2. ALERT CHANNELS ==================== */}
        {subTab === "alerts" && <AlertsTab />}

        {subTab === "probe" && can("probe") && <ProbeTab />}
      </div>
    </MonitoringContext.Provider>
  );
}
