import { createContext, useContext } from "react";
import type { SystemState } from "./useSystemState";

export const SystemContext = createContext<SystemState | null>(null);

/** Shared state of the system view for its tabs. */
export function useSystemCtx(): SystemState {
  const value = useContext(SystemContext);
  if (!value) throw new Error("useSystemCtx() must be used inside <SystemContext.Provider>");
  return value;
}
