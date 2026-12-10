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

  async function updateAllFromCatalog() {
    setBusy(true);
    try {
      const res = await apiRequest<{ updated: string[]; failed: { id: string; error: string }[] }>(
        "/api/v1/modules/catalog/update-all",
        { method: "POST" },
      );
      const updated = res.updated?.length ?? 0;
      const failed = res.failed?.length ?? 0;
      if (failed > 0) {
        pushToast("err", t("system.modCatalogUpdatedAllPartialToast", { count: updated, failed }));
      } else if (updated === 0) {
        pushToast("ok", t("system.modCatalogNoUpdatesToast"));
      } else {
        pushToast("ok", t("system.modCatalogUpdatedAllToast", { count: updated }));
      }
      await Promise.all([load(), loadCatalog()]);
    } catch (e) {
      pushToast("err", (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function activatePendingUpdates() {
    setBusy(true);
    try {
      const res = await apiRequest<{
        activated: string[];
        skipped_unsigned: string[];
        failed: { id: string; error: string }[];
      }>("/api/v1/modules/activate-pending", { method: "POST" });
      const activated = res.activated?.length ?? 0;
      const skipped = res.skipped_unsigned?.length ?? 0;
      const failed = res.failed?.length ?? 0;
      if (failed > 0 || skipped > 0) {
        pushToast(
          failed > 0 ? "err" : "ok",
          t("system.modActivatedPendingPartialToast", { count: activated, skipped, failed }),
        );
      } else if (activated === 0) {
        pushToast("ok", t("system.modActivatePendingNoneToast"));
      } else {
        pushToast("ok", t("system.modActivatedPendingToast", { count: activated }));
      }
      await Promise.all([load(), loadCatalog()]);
    } catch (e) {
      pushToast("err", (e as Error).message);
    } finally {
      setBusy(false);
    }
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
    updateAllFromCatalog,
    activatePendingUpdates,
    saveCatalogUrl,
    catalogVersion,
  };
}

export type ModulesState = ReturnType<typeof useModulesState>;
