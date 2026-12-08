import { useApp } from "./AppContext";

/** Untertab der aktuellen Seite aus der URL (`#/<tab>/<untertab>`); unbekannte Werte fallen auf den ersten zurück. */
export function useSubTab<T extends string>(ids: readonly T[]): [T, (id: T) => void] {
  const { activeTab, subTab, navigate } = useApp();
  const current = (ids as readonly string[]).includes(subTab) ? (subTab as T) : ids[0];
  return [current, (id: T) => navigate(activeTab, id)];
}
