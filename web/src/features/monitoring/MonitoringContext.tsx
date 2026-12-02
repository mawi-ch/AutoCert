import { createContext, useContext } from "react";
import type { MonitoringState } from "./useMonitoringState";

export const MonitoringContext = createContext<MonitoringState | null>(null);

/** Gemeinsamer Zustand der Monitoring-Ansicht für ihre Tabs. */
export function useMonitoringCtx(): MonitoringState {
  const value = useContext(MonitoringContext);
  if (!value) throw new Error("useMonitoringCtx() muss innerhalb von <MonitoringContext.Provider> verwendet werden");
  return value;
}
