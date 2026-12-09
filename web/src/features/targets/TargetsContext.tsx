import { createContext, useContext } from "react";
import type { TargetsState } from "./useTargetsState";

export const TargetsContext = createContext<TargetsState | null>(null);

/** Shared state of the targets view for its tabs. */
export function useTargetsCtx(): TargetsState {
  const value = useContext(TargetsContext);
  if (!value) throw new Error("useTargetsCtx() muss innerhalb von <TargetsContext.Provider> verwendet werden");
  return value;
}
