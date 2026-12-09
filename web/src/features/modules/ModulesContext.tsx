import { createContext, useContext } from "react";
import type { ModulesState } from "./useModulesState";

export const ModulesContext = createContext<ModulesState | null>(null);

/** Shared state of the modules view for its tabs. */
export function useModulesCtx(): ModulesState {
  const value = useContext(ModulesContext);
  if (!value) throw new Error("useModulesCtx() must be used inside <ModulesContext.Provider>");
  return value;
}
