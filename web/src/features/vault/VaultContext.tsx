import { createContext, useContext } from "react";
import type { VaultState } from "./useVaultState";

export const VaultContext = createContext<VaultState | null>(null);

/** Gemeinsamer Zustand der Vault-Ansicht für ihre Tabs. */
export function useVaultCtx(): VaultState {
  const value = useContext(VaultContext);
  if (!value) throw new Error("useVaultCtx() muss innerhalb von <VaultContext.Provider> verwendet werden");
  return value;
}
