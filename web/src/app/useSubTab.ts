import { useApp } from "./AppContext";

/** Subtab of the current page from the URL (`#/<tab>/<subtab>`); unknown values fall back to the first one. */
export function useSubTab<T extends string>(ids: readonly T[]): [T, (id: T) => void] {
  const { activeTab, subTab, navigate } = useApp();
  const current = (ids as readonly string[]).includes(subTab) ? (subTab as T) : ids[0];
  return [current, (id: T) => navigate(activeTab, id)];
}
