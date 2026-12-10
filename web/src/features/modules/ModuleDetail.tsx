import { ArrowUpCircle, Power, PowerOff, ShieldAlert, Trash2, X } from "lucide-react";
import { apiRequest } from "../../api";
import { currentLang, useI18n } from "../../i18n";
import { useConfirm } from "../../components/ConfirmDialog";
import { CopyButton } from "../../components/CopyButton";
import { useModulesCtx } from "./ModulesContext";
import { SignatureBadge, btn, card, pill, useModuleLabels } from "./labels";
import { newerVersion, type ModuleItem } from "./types";

/** Review and actions of one installed module. */
export function ModuleDetail({ m, onClose }: { m: ModuleItem; onClose: () => void }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { busy, run, catalogVersion, installFromCatalog } = useModulesCtx();
  const labels = useModuleLabels();
  const available = catalogVersion(m.id);
  const update = available && newerVersion(available, m.version) ? available : undefined;

  async function activate() {
    const res = await confirm({
      title: t("system.modActivateTitle", { name: m.name }),
      message: (
        <div className="space-y-2">
          <p>
            {m.base_url
              ? t("system.modActivateMessage", { count: m.steps?.length ?? 0, host: m.base_url })
              : t("system.modActivateMessageField", { count: m.steps?.length ?? 0 })}
          </p>
          {m.needs_private_key && (
            <p className="font-semibold text-rose-700 dark:text-rose-300">{t("system.modPrivateKeyWarning")}</p>
          )}
          {!m.signed && (
            <p className="font-semibold text-amber-700 dark:text-amber-300">{t("system.modUnsignedWarning")}</p>
          )}
        </div>
      ),
      confirmLabel: t("system.modActivate"),
      danger: !m.signed || m.needs_private_key,
      requireText: m.signed ? undefined : m.id,
    });
    if (!res.ok) return;
    await run(
      () => apiRequest(`/api/v1/modules/${m.id}/activate`, { method: "POST", body: { confirm_unsigned: !m.signed } }),
      t("system.modActivated", { name: m.name }),
    );
  }

  async function deactivate(remove: boolean) {
    const res = await confirm({
      title: remove ? t("system.modRemoveTitle", { name: m.name }) : t("system.modDeactivateTitle", { name: m.name }),
      message: t("system.modDeactivateMessage"),
      confirmLabel: remove ? t("system.modRemove") : t("system.modDeactivate"),
    });
    if (!res.ok) return;
    const ok = await run(
      () =>
        apiRequest(remove ? `/api/v1/modules/${m.id}` : `/api/v1/modules/${m.id}/deactivate`, {
          method: remove ? "DELETE" : "POST",
        }),
      remove ? t("system.modRemoved", { name: m.name }) : t("system.modDeactivated", { name: m.name }),
    );
    if (ok && remove) onClose();
  }

  const inUse = m.usage > 0 ? t("system.modInUse", { count: m.usage }) : undefined;
  const dt = "text-slate-500 dark:text-slate-400";

  return (
    <section className={`${card} space-y-4 min-w-0`} aria-labelledby="mod-detail-title">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id="mod-detail-title" className="text-lg font-semibold break-words">
            {m.name} <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{m.version}</span>
          </h3>
          <p className="font-mono text-xs text-slate-500 dark:text-slate-400 break-all">{m.id}</p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label={t("system.modCloseDetail")}
          className="shrink-0 p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex flex-wrap gap-1.5">
        <span className={`${pill} bg-sky-500/15 text-sky-800 dark:text-sky-300`}>{labels.kind(m.kind)}</span>
        <span className={`${pill} bg-slate-500/15 text-slate-700 dark:text-slate-300`}>{labels.category(m.category)}</span>
        <span className={`${pill} ${labels.status[m.status].cls}`}>{labels.status[m.status].label}</span>
        <SignatureBadge signedBy={m.signed_by} />
      </div>

      <p className="text-sm text-slate-600 dark:text-slate-300 break-words">{m.description}</p>

      {m.status === "update_pending" && (
        <p className="text-xs text-amber-800 dark:text-amber-300">
          {t("system.modUpdateHint", { active: m.active_version ?? "", next: m.version })}
        </p>
      )}
      {m.needs_private_key && (
        <p className="flex items-start gap-1.5 text-xs font-semibold text-rose-700 dark:text-rose-300">
          <ShieldAlert className="w-4 h-4 shrink-0" aria-hidden="true" /> {t("system.modPrivateKeyWarning")}
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        {update && (
          <button
            type="button"
            onClick={() => void installFromCatalog(m.id, m.name)}
            disabled={busy}
            className={`${btn} bg-sky-600 hover:bg-sky-500 text-white`}
          >
            <ArrowUpCircle className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modCatalogUpdate", { version: update })}
          </button>
        )}
        {m.status !== "active" && (
          <button
            type="button"
            onClick={() => void activate()}
            disabled={busy}
            className={`${btn} bg-emerald-600 hover:bg-emerald-500 text-white`}
          >
            <Power className="w-3.5 h-3.5" aria-hidden="true" />{" "}
            {m.status === "update_pending" ? t("system.modActivateUpdate") : t("system.modActivate")}
          </button>
        )}
        {m.status !== "inactive" && (
          <button
            type="button"
            onClick={() => void deactivate(false)}
            disabled={busy || m.usage > 0}
            title={inUse}
            className={`${btn} border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800`}
          >
            <PowerOff className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modDeactivate")}
          </button>
        )}
        <button
          type="button"
          onClick={() => void deactivate(true)}
          disabled={busy || m.usage > 0}
          title={inUse}
          className={`${btn} text-rose-700 dark:text-rose-300 hover:bg-rose-500/10`}
        >
          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modRemove")}
        </button>
        {inUse && <span className="text-xs text-slate-500 dark:text-slate-400">{inUse}</span>}
      </div>

      <dl className="grid grid-cols-1 sm:grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
        {m.vendor && (
          <>
            <dt className={dt}>{t("system.modVendor")}</dt>
            <dd className="break-words">{m.vendor}</dd>
          </>
        )}
        <dt className={dt}>{t("system.modPublisher")}</dt>
        <dd className="break-words">{m.publisher}</dd>
        <dt className={dt}>{t("system.modHost")}</dt>
        <dd className={m.base_url ? "font-mono break-all" : "break-words"}>{m.base_url || t("system.modHostFromField")}</dd>
        <dt className={dt}>{t("system.modFields")}</dt>
        <dd className="font-mono [overflow-wrap:anywhere]">{(m.fields ?? []).join(", ")}</dd>
        <dt className={dt}>SHA-256</dt>
        <dd className="flex items-center gap-2 min-w-0">
          <span className="font-mono truncate" title={m.sha256}>
            {m.sha256.slice(0, 16)}…
          </span>
          <CopyButton text={m.sha256} />
        </dd>
        <dt className={dt}>{t("system.modSource")}</dt>
        <dd className="break-all">
          <span className="font-mono">{m.source}</span> · {m.installed_by} ·{" "}
          {new Date(m.installed_at).toLocaleString(currentLang())}
        </dd>
        <dt className={dt}>{t("system.modUsage")}</dt>
        <dd>{m.usage || t("system.modUnused")}</dd>
      </dl>

      <details className="rounded-xl border border-slate-200 dark:border-slate-800">
        <summary className="px-3 py-2 text-xs font-semibold cursor-pointer">
          {t("system.modSteps")} ({m.steps?.length ?? 0})
        </summary>
        <ol className="px-3 pb-3 space-y-2 text-xs">
          {(m.steps ?? []).map((s, i) => (
            <li key={i} className="pt-2 border-t border-slate-200 dark:border-slate-800 min-w-0">
              <div className="font-semibold">
                {s.action}: {s.name}
              </div>
              <div className="font-mono [overflow-wrap:anywhere]">
                {s.method} {s.path}
              </div>
              {s.auth && (
                <div className="[overflow-wrap:anywhere]">
                  <span className="text-slate-500 dark:text-slate-400">{t("system.modStepAuth")}: </span>
                  <span className="font-mono">{s.auth}</span>
                  {s.auth_host && (
                    <>
                      {" · "}
                      <span className="text-slate-500 dark:text-slate-400">{t("system.modStepAuthHost")}: </span>
                      <span className="font-mono">{s.auth_host}</span>
                    </>
                  )}
                </div>
              )}
              {s.headers && s.headers.length > 0 && (
                <div className="font-mono text-slate-500 dark:text-slate-400 [overflow-wrap:anywhere]">
                  {s.headers.join(", ")}
                </div>
              )}
              <div className="[overflow-wrap:anywhere]">
                <span className="text-slate-500 dark:text-slate-400">{t("system.modStepUses")}: </span>
                <span className="font-mono">{s.uses.join(", ")}</span>
              </div>
            </li>
          ))}
        </ol>
      </details>

      {m.readme && (
        <details className="rounded-xl border border-slate-200 dark:border-slate-800">
          <summary className="px-3 py-2 text-xs font-semibold cursor-pointer">README</summary>
          <pre className="mx-3 mb-3 whitespace-pre-wrap break-words p-3 rounded-lg bg-slate-50 dark:bg-slate-950 max-h-80 overflow-auto text-xs">
            {m.readme}
          </pre>
        </details>
      )}
    </section>
  );
}
