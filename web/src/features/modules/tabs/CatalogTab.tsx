import React, { useEffect, useMemo, useState } from "react";
import { ArrowUpCircle, CheckCircle2, Download, KeyRound, RefreshCw, Search, TriangleAlert } from "lucide-react";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { Field } from "../../../components/Field";
import { plainInputProps } from "../../../lib/noAutofill";
import { useModulesCtx } from "../ModulesContext";
import { CATEGORY_ORDER, btn, card, input, pill, useModuleLabels } from "../labels";
import type { CatalogEntry, ModuleKind } from "../types";

/** Official (or mirrored) module catalog, grouped by category. */
export function CatalogTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { catalog, catalogLoading, loadCatalog, busy, installFromCatalog, updateAllFromCatalog, saveCatalogUrl } =
    useModulesCtx();
  const labels = useModuleLabels();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<"" | ModuleKind>("");
  const [url, setUrl] = useState("");
  useEffect(() => {
    if (catalog) setUrl(catalog.url === catalog.default_url ? "" : catalog.url);
  }, [catalog]);
  const updatable = useMemo(() => catalog?.modules.filter((m) => m.status === "update_available") ?? [], [catalog]);

  async function handleUpdateAll() {
    const res = await confirm({
      title: t("system.modCatalogUpdateAllTitle", { count: updatable.length }),
      message: (
        <div className="space-y-2">
          <p>{t("system.modCatalogUpdateAllMessage", { count: updatable.length })}</p>
          <p className="text-xs text-slate-500 dark:text-slate-400 break-words">
            {updatable.map((m) => `${m.name} (${m.version})`).join(", ")}
          </p>
        </div>
      ),
      confirmLabel: t("system.modCatalogUpdateAll", { count: updatable.length }),
      danger: false,
    });
    if (!res.ok) return;
    await updateAllFromCatalog();
  }

  const groups = useMemo(() => {
    const q = query.trim().toLowerCase();
    const out = new Map<string, CatalogEntry[]>();
    for (const e of catalog?.modules ?? []) {
      if (kind && e.kind !== kind) continue;
      if (q && ![e.name, e.id, e.vendor ?? "", e.description].some((s) => s.toLowerCase().includes(q))) continue;
      const key = `${e.kind}:${e.category}`;
      out.set(key, [...(out.get(key) ?? []), e]);
    }
    const rank = (key: string) => {
      const [k, c] = key.split(":");
      return (k === "dns" ? 100 : 0) + (CATEGORY_ORDER.indexOf(c) + 1 || 99);
    };
    return [...out.entries()].sort((a, b) => rank(a[0]) - rank(b[0]));
  }, [catalog, query, kind]);

  async function submitUrl(e: React.FormEvent) {
    e.preventDefault();
    await saveCatalogUrl(url.trim());
  }

  return (
    <div className="space-y-5">
      <div className={`${card} space-y-3`}>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <p className="text-sm text-slate-600 dark:text-slate-300 break-words min-w-0">
            {catalog?.source === "remote"
              ? t("system.modCatalogSourceRemote", { url: catalog.url })
              : t("system.modCatalogIntro")}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            {updatable.length > 0 && (
              <button
                type="button"
                onClick={() => void handleUpdateAll()}
                disabled={busy || catalogLoading}
                className={`${btn} bg-sky-600 hover:bg-sky-500 text-white`}
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                {t("system.modCatalogUpdateAll", { count: updatable.length })}
              </button>
            )}
            <button
              type="button"
              onClick={() => void loadCatalog()}
              disabled={catalogLoading}
              className={`${btn} border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800`}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${catalogLoading ? "animate-spin" : ""}`} aria-hidden="true" />{" "}
              {t("system.modCatalogReload")}
            </button>
          </div>
        </div>
        {catalog?.source === "bundled" && (
          <p className="flex items-start gap-2 text-xs text-amber-800 dark:text-amber-300 break-words">
            <TriangleAlert className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span className="min-w-0">{t("system.modCatalogSourceBundled", { error: catalog.error ?? "" })}</span>
          </p>
        )}
        <details className="rounded-xl border border-slate-200 dark:border-slate-800">
          <summary className="px-3 py-2 text-xs font-semibold cursor-pointer">{t("system.modCatalogSettings")}</summary>
          <form onSubmit={submitUrl} autoComplete="off" className="px-3 pb-3 grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-2 items-end">
            <Field label={t("system.modCatalogUrl")} hint={t("system.modCatalogUrlHint")}>
              <input
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder={catalog?.default_url}
                {...plainInputProps}
                className={`${input} font-mono`}
              />
            </Field>
            <button type="submit" disabled={busy} className={`${btn} bg-sky-600 hover:bg-sky-500 text-white h-[38px] sm:mb-5`}>
              {t("system.modCatalogUrlSave")}
            </button>
          </form>
        </details>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-2 items-end">
        <Field label={t("system.modSearch")}>
          <div className="relative">
            <Search className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" aria-hidden="true" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              {...plainInputProps}
              className={`${input} pl-9`}
            />
          </div>
        </Field>
        <Field label={t("system.modFilterKind")}>
          <select value={kind} onChange={(e) => setKind(e.target.value as "" | ModuleKind)} className={input}>
            <option value="">{t("system.modFilterAll")}</option>
            <option value="target">{labels.kind("target")}</option>
            <option value="dns">{labels.kind("dns")}</option>
          </select>
        </Field>
      </div>

      {catalogLoading && !catalog && <p className="text-sm text-slate-500 dark:text-slate-400">{t("system.modCatalogLoading")}</p>}
      {catalog && groups.length === 0 && (
        <p className="text-sm text-slate-500 dark:text-slate-400">{t("system.modCatalogEmpty")}</p>
      )}

      {groups.map(([key, entries]) => {
        const [k, c] = key.split(":");
        return (
          <section key={key} aria-labelledby={`cat-${key}`} className="space-y-2">
            <h3 id={`cat-${key}`} className="text-sm font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {labels.category(c)} <span className="font-normal normal-case">· {labels.kind(k as ModuleKind)}</span>
            </h3>
            <ul className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {entries.map((e) => (
                <li key={e.id} className={`${card} !p-4 flex flex-col gap-2 min-w-0`}>
                  <div className="min-w-0">
                    <h4 className="font-semibold break-words">{e.name}</h4>
                    <p className="text-xs text-slate-500 dark:text-slate-400 break-words">
                      {e.vendor ? `${e.vendor} · ` : ""}
                      <span className="font-mono">{e.version}</span>
                    </p>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300 break-words flex-1">{e.description}</p>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {e.status === "installed" && (
                      <span className={`${pill} bg-emerald-500/15 text-emerald-700 dark:text-emerald-300`}>
                        <CheckCircle2 className="w-3 h-3" aria-hidden="true" /> {t("system.modCatalogInstalled")}
                      </span>
                    )}
                    {e.status === "update_available" && (
                      <span className={`${pill} bg-sky-500/15 text-sky-800 dark:text-sky-300`}>
                        <ArrowUpCircle className="w-3 h-3" aria-hidden="true" />{" "}
                        {t("system.modUpdateAvailable", { version: e.version })}
                      </span>
                    )}
                    {e.needs_private_key && (
                      <span className={`${pill} bg-rose-500/15 text-rose-700 dark:text-rose-300`}>
                        <KeyRound className="w-3 h-3" aria-hidden="true" /> {t("system.modCatalogNeedsKey")}
                      </span>
                    )}
                  </div>
                  {e.status !== "installed" && (
                    <button
                      type="button"
                      onClick={() => void installFromCatalog(e.id, e.name)}
                      disabled={busy}
                      className={`${btn} bg-sky-600 hover:bg-sky-500 text-white w-fit`}
                    >
                      <Download className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                      {e.status === "update_available"
                        ? t("system.modCatalogUpdate", { version: e.version })
                        : t("system.modCatalogInstall")}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          </section>
        );
      })}
    </div>
  );
}
