import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowUpCircle, BadgeCheck, Download, Power, Search, ShieldAlert } from "lucide-react";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { Field } from "../../../components/Field";
import { plainInputProps } from "../../../lib/noAutofill";
import { useModulesCtx } from "../ModulesContext";
import { ModuleDetail } from "../ModuleDetail";
import { btn, card, input, pill, useModuleLabels } from "../labels";
import { newerVersion, type ModuleKind, type ModuleStatus } from "../types";

/** Compact list of the installed modules with filters; a click opens review and actions. */
export function InstalledTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const {
    mods,
    selectedId,
    setSelectedId,
    catalogVersion,
    busy,
    catalogLoading,
    updateAllFromCatalog,
    activatePendingUpdates,
  } = useModulesCtx();
  const labels = useModuleLabels();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<"" | ModuleKind>("");
  const [status, setStatus] = useState<"" | ModuleStatus>("");
  const detailRef = useRef<HTMLDivElement>(null);

  const catalogUpdatable = useMemo(
    () =>
      mods.filter((m) => {
        const avail = catalogVersion(m.id);
        return Boolean(avail && newerVersion(avail, m.version));
      }),
    [mods, catalogVersion],
  );
  const pendingSigned = useMemo(
    () => mods.filter((m) => m.status === "update_pending" && m.signed),
    [mods],
  );

  async function handleUpdateAll() {
    const res = await confirm({
      title: t("system.modCatalogUpdateAllTitle", { count: catalogUpdatable.length }),
      message: (
        <div className="space-y-2">
          <p>{t("system.modCatalogUpdateAllMessage", { count: catalogUpdatable.length })}</p>
          <p className="text-xs text-slate-500 dark:text-slate-400 break-words">
            {catalogUpdatable.map((m) => `${m.name} (${m.version} -> ${catalogVersion(m.id)})`).join(", ")}
          </p>
        </div>
      ),
      confirmLabel: t("system.modCatalogUpdateAll", { count: catalogUpdatable.length }),
      danger: false,
    });
    if (!res.ok) return;
    await updateAllFromCatalog();
  }

  async function handleActivatePending() {
    const hasKeyMod = pendingSigned.some((m) => m.needs_private_key);
    const res = await confirm({
      title: t("system.modActivatePendingTitle", { count: pendingSigned.length }),
      message: (
        <div className="space-y-2">
          <p>{t("system.modActivatePendingMessage", { count: pendingSigned.length })}</p>
          <p className="text-xs text-slate-500 dark:text-slate-400 break-words">
            {pendingSigned.map((m) => `${m.name} (${m.active_version ?? ""} -> ${m.version})`).join(", ")}
          </p>
          {hasKeyMod && <p className="font-semibold text-rose-700 dark:text-rose-300">{t("system.modPrivateKeyWarning")}</p>}
        </div>
      ),
      confirmLabel: t("system.modActivatePendingAll", { count: pendingSigned.length }),
      danger: hasKeyMod,
    });
    if (!res.ok) return;
    await activatePendingUpdates();
  }

  const list = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...mods].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" })).filter(
      (m) =>
        (!kind || m.kind === kind) &&
        (!status || m.status === status) &&
        (!q || [m.name, m.id, m.vendor ?? "", m.description].some((s) => s.toLowerCase().includes(q))),
    );
  }, [mods, query, kind, status]);
  const selected = mods.find((m) => m.id === selectedId);

  // On narrow screens the detail panel sits below the list: bring it into view.
  useEffect(() => {
    if (selected && window.innerWidth < 1024) detailRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [selected]);

  if (mods.length === 0) {
    return <p className="text-sm text-slate-500 dark:text-slate-400">{t("system.modEmpty")}</p>;
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
      <div className={`${card} lg:col-span-7 space-y-3 min-w-0`}>
        {(catalogUpdatable.length > 0 || pendingSigned.length > 0) && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-sky-200 dark:border-sky-900/60 bg-sky-50/70 dark:bg-sky-950/30 p-3">
            <p className="text-xs text-slate-700 dark:text-slate-300 min-w-0 flex-1 basis-52 break-words">
              {t("system.modBulkActionsHint")}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              {catalogUpdatable.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleUpdateAll()}
                  disabled={busy || catalogLoading}
                  className={`${btn} bg-sky-600 hover:bg-sky-500 text-white`}
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                  {t("system.modCatalogUpdateAll", { count: catalogUpdatable.length })}
                </button>
              )}
              {pendingSigned.length > 0 && (
                <button
                  type="button"
                  onClick={() => void handleActivatePending()}
                  disabled={busy}
                  className={`${btn} bg-emerald-600 hover:bg-emerald-500 text-white`}
                >
                  <Power className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                  {t("system.modActivatePendingAll", { count: pendingSigned.length })}
                </button>
              )}
            </div>
          </div>
        )}
        <div className="grid grid-cols-2 xl:grid-cols-[1fr_9rem_9rem] gap-2 items-end">
          <div className="col-span-2 xl:col-span-1 min-w-0">
          <Field label={t("system.modSearch")}>
            <div className="relative">
              <Search
                className="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                {...plainInputProps}
                className={`${input} pl-9`}
              />
            </div>
          </Field>
          </div>
          <Field label={t("system.modFilterKind")}>
            <select value={kind} onChange={(e) => setKind(e.target.value as "" | ModuleKind)} className={input}>
              <option value="">{t("system.modFilterAll")}</option>
              <option value="target">{labels.kind("target")}</option>
              <option value="dns">{labels.kind("dns")}</option>
            </select>
          </Field>
          <Field label={t("system.modFilterStatus")}>
            <select value={status} onChange={(e) => setStatus(e.target.value as "" | ModuleStatus)} className={input}>
              <option value="">{t("system.modFilterAll")}</option>
              {(["active", "inactive", "update_pending"] as const).map((s) => (
                <option key={s} value={s}>
                  {labels.status[s].label}
                </option>
              ))}
            </select>
          </Field>
        </div>

        {list.length === 0 ? (
          <p className="text-sm text-slate-500 dark:text-slate-400">{t("system.modNoMatch")}</p>
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800" aria-label={t("system.modInstalledTitle")}>
            {list.map((m) => {
              const available = catalogVersion(m.id);
              const update = available && newerVersion(available, m.version) ? available : undefined;
              const active = m.id === selectedId;
              return (
                <li key={m.id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(active ? null : m.id)}
                    aria-pressed={active}
                    className={`w-full text-left px-2 py-2.5 rounded-xl grid grid-cols-[1fr_auto] gap-x-3 gap-y-1 items-center cursor-pointer focus-visible:outline-2 focus-visible:outline-sky-500 ${
                      active ? "bg-sky-500/10" : "hover:bg-slate-50 dark:hover:bg-slate-800/60"
                    }`}
                  >
                    <span className="min-w-0">
                      <span className="flex items-center gap-1.5 font-semibold text-sm break-words">
                        {m.name}
                        {m.signed ? (
                          <BadgeCheck
                            className="w-3.5 h-3.5 shrink-0 text-emerald-600 dark:text-emerald-400"
                            aria-label={t("system.modSignedBy", { name: m.signed_by ?? "" })}
                          />
                        ) : (
                          <ShieldAlert
                            className="w-3.5 h-3.5 shrink-0 text-amber-600 dark:text-amber-400"
                            aria-label={t("system.modUnsigned")}
                          />
                        )}
                      </span>
                      <span className="block text-xs text-slate-500 dark:text-slate-400 break-words">
                        {labels.kind(m.kind)} · {labels.category(m.category)}
                        {m.vendor ? ` · ${m.vendor}` : ""} · <span className="font-mono">{m.version}</span>
                        {m.usage > 0 ? ` · ${t("system.modInUse", { count: m.usage })}` : ""}
                      </span>
                    </span>
                    <span className="flex flex-col items-end gap-1">
                      <span className={`${pill} ${labels.status[m.status].cls}`}>{labels.status[m.status].label}</span>
                      {update && (
                        <span className={`${pill} bg-sky-500/15 text-sky-800 dark:text-sky-300`}>
                          <ArrowUpCircle className="w-3 h-3" aria-hidden="true" />{" "}
                          {t("system.modUpdateAvailable", { version: update })}
                        </span>
                      )}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>

      <div
        ref={detailRef}
        className="lg:col-span-5 min-w-0 scroll-mt-4 lg:sticky lg:top-20 lg:max-h-[calc(100vh-6rem)] lg:overflow-y-auto rounded-2xl"
      >
        {selected ? (
          <ModuleDetail key={selected.id} m={selected} onClose={() => setSelectedId(null)} />
        ) : (
          <p className={`${card} text-sm text-slate-500 dark:text-slate-400`}>{t("system.modSelectHint")}</p>
        )}
      </div>
    </div>
  );
}
