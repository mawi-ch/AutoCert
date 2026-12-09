import { createContext, useContext } from "react";
import type { VaultState } from "./useVaultState";

export const VaultContext = createContext<VaultState | null>(null);

/** Shared state of the vault view for its tabs. */
export function useVaultCtx(): VaultState {
  const value = useContext(VaultContext);
  if (!value) throw new Error("useVaultCtx() must be used inside <VaultContext.Provider>");
  return value;
}
