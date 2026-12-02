import { createContext, useContext } from "react";
import type { AppState } from "./useAppState";

export const AppContext = createContext<AppState | null>(null);

/** Zugriff auf den gemeinsamen Anwendungszustand (Sitzung, Mandant, CAs, Zertifikate, Toasts, ...). */
export function useApp(): AppState {
  const value = useContext(AppContext);
  if (!value) throw new Error("useApp() muss innerhalb von <AppContext.Provider> verwendet werden");
  return value;
}
