import { createContext, useContext } from "react";
import type { MonitoringState } from "./useMonitoringState";

export const MonitoringContext = createContext<MonitoringState | null>(null);

/** Shared state of the monitoring view for its tabs. */
export function useMonitoringCtx(): MonitoringState {
  const value = useContext(MonitoringContext);
  if (!value) throw new Error("useMonitoringCtx() must be used inside <MonitoringContext.Provider>");
  return value;
}
