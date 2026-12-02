import { createContext, useContext } from "react";
import type { PkiState } from "./usePkiState";

export const PkiContext = createContext<PkiState | null>(null);

/** Gemeinsamer Zustand der Pki-Ansicht für ihre Tabs. */
export function usePkiCtx(): PkiState {
  const value = useContext(PkiContext);
  if (!value) throw new Error("usePkiCtx() muss innerhalb von <PkiContext.Provider> verwendet werden");
  return value;
}
