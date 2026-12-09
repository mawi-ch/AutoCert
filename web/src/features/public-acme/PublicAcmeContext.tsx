import { createContext, useContext } from "react";
import type { PublicAcmeState } from "./usePublicAcmeState";

export const PublicAcmeContext = createContext<PublicAcmeState | null>(null);

/** Shared state of the PublicAcme view for its tabs. */
export function usePublicAcmeCtx(): PublicAcmeState {
  const value = useContext(PublicAcmeContext);
  if (!value) throw new Error("usePublicAcmeCtx() muss innerhalb von <PublicAcmeContext.Provider> verwendet werden");
  return value;
}
