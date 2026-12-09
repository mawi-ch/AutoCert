import { Props, useMonitoringState } from "./useMonitoringState";
import { SsoTab } from "./tabs/SsoTab";
import { MonitoringContext } from "./MonitoringContext";

/** Sign-in & SSO (AD/LDAPS, Entra ID) – tab of the "Users & sign-in" page. */
export function SsoView(props: Props) {
  const state = useMonitoringState(props);
  return (
    <MonitoringContext.Provider value={state}>
      <SsoTab />
    </MonitoringContext.Provider>
  );
}
