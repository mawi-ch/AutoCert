import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import type { CatalogResponse, ModuleItem, TrustedKey } from "./types";

export function useModulesState() {
  const { t } = useI18n();
  const { pushToast } = useApp();
  const [mods, setMods] = useState<ModuleItem[]>([]);
  const [keys, setKeys] = useState<TrustedKey[]>([]);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [catalogLoading, setCatalogLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await apiRequest<{ modules: ModuleItem[]; keys: TrustedKey[] }>("/api/v1/modules");
      setMods(r.modules ?? []);
      setKeys(r.keys ?? []);
    } catch (e) {
      pushToast("err", (e as Error).message);
    }
  }, [pushToast]);

  const loadCatalog = useCallback(async () => {
    setCatalogLoading(true);
    try {
      setCatalog(await apiRequest<CatalogResponse>("/api/v1/modules/catalog"));
    } catch (e) {
      pushToast("err", (e as Error).message);
    } finally {
      setCatalogLoading(false);
    }
  }, [pushToast]);

  useEffect(() => {
    void load();
    void loadCatalog();
  }, [load, loadCatalog]);

  /** Runs an action, shows the result and reloads modules and catalog. */
  async function run(fn: () => Promise<unknown>, ok: string): Promise<boolean> {
    setBusy(true);
    try {
      await fn();
      pushToast("ok", ok);
      await Promise.all([load(), loadCatalog()]);
      return true;
    } catch (e) {
      pushToast("err", (e as Error).message);
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function installFromCatalog(id: string, name: string) {
    const ok = await run(
      () => apiRequest(`/api/v1/modules/catalog/${encodeURIComponent(id)}/install`, { method: "POST" }),
      t("system.modCatalogInstalledToast", { name }),
    );
    if (ok) setSelectedId(id);
  }

  async function saveCatalogUrl(url: string) {
    await run(
      () => apiRequest("/api/v1/modules/catalog", { method: "PUT", body: { url } }),
      t("system.modCatalogUrlSaved"),
    );
  }

  const catalogVersion = (id: string) => catalog?.modules.find((c) => c.id === id)?.version;

  return {
    mods,
    keys,
    catalog,
    catalogLoading,
    busy,
    selectedId,
    setSelectedId,
    load,
    loadCatalog,
    run,
    installFromCatalog,
    saveCatalogUrl,
    catalogVersion,
  };
}

export type ModulesState = ReturnType<typeof useModulesState>;
