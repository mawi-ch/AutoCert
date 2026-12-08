import { Props, useMonitoringState } from "./useMonitoringState";
import { SsoTab } from "./tabs/SsoTab";
import { MonitoringContext } from "./MonitoringContext";

/** Anmeldung & SSO (AD/LDAPS, Entra ID) – Tab der Seite „Benutzer & Anmeldung“. */
export function SsoView(props: Props) {
  const state = useMonitoringState(props);
  return (
    <MonitoringContext.Provider value={state}>
      <SsoTab />
    </MonitoringContext.Provider>
  );
}
