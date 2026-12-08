import { KeyRound } from "lucide-react";
import { useI18n } from "../../i18n";
import { Props, useMonitoringState } from "./useMonitoringState";
import { SsoTab } from "./tabs/SsoTab";
import { MonitoringContext } from "./MonitoringContext";

/** Anmeldung & SSO (AD/LDAPS, Entra ID) als eigene Seite unter Administration. */
export function SsoView(props: Props) {
  const { t } = useI18n();
  const state = useMonitoringState(props);
  return (
    <MonitoringContext.Provider value={state}>
      <div className="space-y-6">
        <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
          <KeyRound className="w-6 h-6 text-sky-500" aria-hidden="true" /> {t("monitoring.activeDirectoryLdapsEntra")}
        </h2>
        <SsoTab />
      </div>
    </MonitoringContext.Provider>
  );
}
