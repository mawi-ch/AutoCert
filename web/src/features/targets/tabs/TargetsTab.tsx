import { useEffect, useState } from "react";
import { Pencil, Play, Plus, Server, Trash2 } from "lucide-react";
import { apiRequest, type TargetItem } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useTargetsCtx } from "../TargetsContext";
import { useApp } from "../../../app/AppContext";
import { Button } from "../../../components/ui/Button";
import { ErrorText } from "../../../components/ErrorText";
import { ConnectSystemPanel, MODE_LABEL, deployable } from "../ConnectSystemPanel";


export function TargetsTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { subTab, navigate } = useApp();
  const { certs, targets, templates, agents, onRefresh, pushToast, busy, setBusy, applyTemplateDefaults } = useTargetsCtx();
  const activeCerts = certs.filter(deployable);
  // #/targets/targets/new[/<certificate>] (from "New", an order or the certificate view) opens the guided flow.
  const [panel, setPanel] = useState<{ certId?: string; edit?: TargetItem } | null>(null);
  useEffect(() => {
    if (!subTab.startsWith("targets/new")) return;
    setPanel({ certId: subTab.slice("targets/new/".length) || undefined });
  }, [subTab]);
  function closePanel() {
    // The panel shares its form state with "connect": do not carry the edited settings over.
    if (panel?.edit && templates[0]) applyTemplateDefaults(templates[0]);
    setPanel(null);
    if (subTab.startsWith("targets/new")) navigate("targets", "targets");
  }
  const canCreate = can("export_key");

  async function handleDeployTarget(id: string) {
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string; object_name: string }>(`/api/v1/targets/${id}/deploy`, { method: "POST" });
      pushToast("ok", res.message || t("targets.deploymentTriggered"));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
      await onRefresh();
    }
  }
  async function handleAssignCert(targetId: string, certId: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/targets/${targetId}/assign`, { method: "PUT", body: { assigned_cert_id: certId } });
      pushToast("ok", t("targets.certificateAssignmentUpdated"));
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDeleteTarget(id: string) {
    const name = targets.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: t("targets.deleteTarget"),
      message: t("targets.removedStoredCredentialsLost", { name }),
      confirmLabel: t("common.delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/targets/${id}`, { method: "DELETE" });
      pushToast("ok", t("targets.targetRemoved"));
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const connect = canCreate && (
    <Button variant="primary" size="sm" onClick={() => setPanel({})}>
      <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("targets.connectTitle")}
    </Button>
  );

  return (
    <>
      {targets.length === 0 ? (
        <div className="py-16 px-6 rounded-xl border border-dashed border-line-strong text-center space-y-4">
          <Server className="w-8 h-8 mx-auto text-ink-faint" aria-hidden="true" />
          <p className="text-sm text-ink-muted max-w-md mx-auto">{t("targets.targetSystemConfiguredYet")}</p>
          {connect}
        </div>
      ) : (
        <section className="rounded-xl border border-line bg-surface">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 h-14 border-b border-line">
            <h3 className="text-sm font-semibold">
              {t("targets.configuredTargetSystems")} <span className="text-ink-faint font-normal tabular-nums">{targets.length}</span>
            </h3>
            {connect}
          </div>
          <ul className="divide-y divide-line">
            {targets.map((tg) => {
              const agent = agents.find((a) => a.id === tg.agent_id);
              const mode = MODE_LABEL[tg.execution_mode as keyof typeof MODE_LABEL];
              return (
                <li key={tg.id} className="grid grid-cols-1 xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1fr)_auto] gap-x-6 gap-y-3 items-center px-4 py-3">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold break-words">{tg.name}</div>
                    <div className="text-xs text-ink-muted break-words">
                      {templates.find((x) => x.type === tg.connector_type)?.name ?? tg.connector_type}
                      {" · "}
                      {mode ? t(mode) : tg.execution_mode}
                      {agent && ` · ${agent.name}`}
                    </div>
                    <DeployStatus status={tg.last_deploy_status} />
                  </div>
                  <label className="flex items-center gap-2 min-w-0">
                    <span className="text-xs text-ink-muted shrink-0">{t("targets.certificate")}</span>
                    <select
                      value={tg.assigned_cert_id || ""}
                      onChange={(e) => handleAssignCert(tg.id, e.target.value)}
                      disabled={!can("deploy_target")}
                      className="flex-1 min-w-0 h-8 px-2 rounded-lg bg-inset border border-line-strong text-sm"
                    >
                      <option value="">{t("targets.assignCertificate")}</option>
                      {/* A certificate assigned earlier stays visible even if it would no longer be offered. */}
                      {[...activeCerts, ...certs.filter((c) => c.id === tg.assigned_cert_id && !deployable(c))].map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.common_name})
                        </option>
                      ))}
                    </select>
                  </label>
                  <div className="flex items-center gap-1.5 xl:justify-end">
                    {canCreate && (
                      <button
                        type="button"
                        onClick={() => setPanel({ edit: tg })}
                        disabled={busy}
                        aria-label={t("targets.editTitle", { name: tg.name })}
                        className="p-2 rounded-lg text-ink-faint hover:text-ink hover:bg-raised cursor-pointer"
                      >
                        <Pencil className="w-4 h-4" aria-hidden="true" />
                      </button>
                    )}
                    {can("deploy_target") && (
                      <>
                        <Button size="sm" onClick={() => handleDeployTarget(tg.id)} disabled={busy || !tg.assigned_cert_id}>
                          <Play className="w-3.5 h-3.5" aria-hidden="true" /> {t("targets.deployNow")}
                        </Button>
                        <button
                          type="button"
                          onClick={() => handleDeleteTarget(tg.id)}
                          disabled={busy}
                          aria-label={t("targets.deleteTarget")}
                          className="p-2 rounded-lg text-ink-faint hover:text-rose-600 dark:hover:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" aria-hidden="true" />
                        </button>
                      </>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        </section>
      )}
      {panel && <ConnectSystemPanel key={panel.edit?.id ?? "new"} initialCertId={panel.certId} edit={panel.edit} onClose={closePanel} />}
    </>
  );
}

/** Last rollout in words; the server stores "ok: …", "error: …" or "queued_for_agent:<job>". */
function DeployStatus({ status }: { status?: string }) {
  const { t } = useI18n();
  const [text, tone] = !status
    ? [t("targets.readyDeployedYet"), "text-ink-faint"]
    : status.startsWith("queued_for_agent:")
      ? [t("targets.statusQueued"), "text-ink-muted"]
      : status.startsWith("error: ")
        ? [<ErrorText prefix={t("targets.statusFailed")} text={status.slice(7)} />, "text-rose-700 dark:text-rose-300"]
        : status.startsWith("ok: ")
          ? [t("targets.statusOk", { detail: status.slice(4) }), "text-emerald-700 dark:text-emerald-300"]
          : [status, "text-ink-faint"];
  return <div className={`text-xs mt-0.5 break-words ${tone}`}>{text}</div>;
}
