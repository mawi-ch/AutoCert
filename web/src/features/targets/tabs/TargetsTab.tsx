import React, { useEffect, useState } from "react";
import { Play, Plus, Trash2 } from "lucide-react";
import { apiRequest, type TargetTemplate } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useTargetsCtx } from "../TargetsContext";
import { useApp } from "../../../app/AppContext";
import { plainInputProps, secretInputProps } from "../../../lib/noAutofill";
import { ModuleCatalogHint } from "../../modules/ModuleCatalogHint";
import { IISSitePicker } from "../IISSitePicker";
import { CATEGORY_ORDER, useModuleLabels } from "../../modules/labels";

export function TargetsTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { subTab, navigate } = useApp();
  const {
    certs,
    targets,
    onRefresh,
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
    templates,
    agents,
    selectedType,
    execMode,
    setExecMode,
    cfgValues,
    setCfgValues,
    credValues,
    setCredValues,
    applyTemplateDefaults,
  } = useTargetsCtx();
  // target system form
  const [selectedCategory, setSelectedCategory] =
    useState<TargetTemplate["category"]>("appliance");
  const [targetName, setTargetName] = useState("");
  const [selectedAgentId, setSelectedAgentId] = useState("");
  const [assignedCertId, setAssignedCertId] = useState("");
  const activeCerts = certs.filter((c) => c.status !== "revoked");
  const filteredTemplates = templates.filter(
    (t) => t.category === selectedCategory,
  );
  const currentTpl =
    filteredTemplates.find((t) => t.type === selectedType) ||
    filteredTemplates[0];
  // After loading, show the category of the preselected template.
  useEffect(() => {
    const cur = templates.find((t) => t.type === selectedType);
    if (cur) setSelectedCategory(cur.category);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [templates]);
  const moduleLabels = useModuleLabels();
  // Built-in templates first, then module templates grouped by their module category.
  const groupRank = (g?: string) =>
    g ? CATEGORY_ORDER.indexOf(g) + 1 || 99 : 0;
  const templateGroups: [string, TargetTemplate[]][] = [];
  for (const tpl of [...filteredTemplates].sort(
    (a, b) => groupRank(a.group) - groupRank(b.group),
  )) {
    const g = tpl.group ?? "";
    const last = templateGroups[templateGroups.length - 1];
    if (last && last[0] === g) last[1].push(tpl);
    else templateGroups.push([g, [tpl]]);
  }
  function handleCategoryChange(cat: TargetTemplate["category"]) {
    setSelectedCategory(cat);
    const first = templates.find((t) => t.category === cat);
    if (first) applyTemplateDefaults(first);
  }
  // Form only on demand; without target systems it is the empty state.
  const [showForm, setShowForm] = useState(false);
  // #/targets/targets/new/<certificate> (from the certificate view) opens the form with this certificate.
  const prefillCertId = subTab.startsWith("targets/new/")
    ? subTab.slice("targets/new/".length)
    : "";
  useEffect(() => {
    if (!prefillCertId) return;
    setAssignedCertId(prefillCertId);
    setShowForm(true);
  }, [prefillCertId]);
  // Only offer agents that can run the job: site relay or a matching operating system.
  const fittingAgents = agents.filter((a) =>
    execMode === "site_relay"
      ? a.is_site_relay
      : a.os_arch.startsWith(
          currentTpl?.type === "agent_linux" ? "linux" : "windows",
        ),
  );
  const formOpen = can("export_key") && (showForm || targets.length === 0);
  async function handleCreateTarget(e: React.FormEvent) {
    e.preventDefault();
    if (!currentTpl) return;
    setBusy(true);
    try {
      await apiRequest("/api/v1/targets", {
        method: "POST",
        body: {
          name: targetName,
          connector_type: currentTpl.type,
          execution_mode: execMode,
          agent_id: execMode === "direct" ? "" : selectedAgentId,
          assigned_cert_id: assignedCertId,
          config: cfgValues,
          credentials: credValues,
        },
      });
      setTargetName("");
      setCredValues({});
      setShowForm(false);
      pushToast("ok", t("targets.targetSavedSecurely", { targetName }));
      onFirewallChange?.(t("targets.firewallHintTarget", { name: targetName }));
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDeployTarget(id: string) {
    setBusy(true);
    try {
      const res = await apiRequest<{ message: string; object_name: string }>(
        `/api/v1/targets/${id}/deploy`,
        {
          method: "POST",
        },
      );
      pushToast("ok", res.message || t("targets.deploymentTriggered"));
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }
  async function handleAssignCert(targetId: string, certId: string) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/targets/${targetId}/assign`, {
        method: "PUT",
        body: { assigned_cert_id: certId },
      });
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
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {formOpen && (
          <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Plus className="w-4 h-4 text-sky-500" />{" "}
              {t("targets.connectNewTargetSystem")}
            </h3>

            {/* Category choice */}
            <div className="grid grid-cols-3 gap-1.5 p-1 rounded-xl bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
              {(
                [
                  ["appliance", t("targets.firewallsHypervisors")],
                  ["webserver_cloud", t("targets.webCloud")],
                  ["agent_local", "Windows/Linux"],
                ] as const
              ).map(([cat, label]) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => handleCategoryChange(cat)}
                  className={`py-1.5 px-2 rounded-lg text-xs font-semibold cursor-pointer transition ${
                    selectedCategory === cat
                      ? "bg-sky-600 text-white shadow-sm"
                      : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100"
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <form onSubmit={handleCreateTarget} className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("targets.systemTemplate")}
                </label>
                <select
                  value={currentTpl?.type || ""}
                  onChange={(e) => {
                    const found = templates.find(
                      (t) => t.type === e.target.value,
                    );
                    if (found) applyTemplateDefaults(found);
                  }}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  {templateGroups.map(([group, list]) =>
                    group ? (
                      <optgroup
                        key={group}
                        label={moduleLabels.category(group)}
                      >
                        {list.map((tpl) => (
                          <option key={tpl.type} value={tpl.type}>
                            {tpl.name}
                          </option>
                        ))}
                      </optgroup>
                    ) : (
                      list.map((tpl) => (
                        <option key={tpl.type} value={tpl.type}>
                          {tpl.name}
                        </option>
                      ))
                    ),
                  )}
                </select>
                {filteredTemplates.length === 0 && (
                  <p className="text-xs text-amber-800 dark:text-amber-300 mt-1.5">
                    {t("system.modNoTemplates")}
                  </p>
                )}
                {currentTpl && filteredTemplates.length > 0 && (
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5">
                    {currentTpl.description}
                  </p>
                )}
                <div className="mt-1.5">
                  <ModuleCatalogHint />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("common.name2")}
                </label>
                <input
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  required
                  placeholder={t("targets.eGFw01Pve01")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>

              {/* Dynamic config fields */}
              {currentTpl?.config_fields.map((f) => (
                <div key={f.key}>
                  {f.input_type === "checkbox" ? (
                    <label className="flex items-center gap-2 text-xs font-medium cursor-pointer py-1">
                      <input
                        type="checkbox"
                        checked={Boolean(cfgValues[f.key])}
                        onChange={(e) =>
                          setCfgValues({
                            ...cfgValues,
                            [f.key]: e.target.checked,
                          })
                        }
                      />
                      {f.label}
                    </label>
                  ) : f.input_type === "select" ? (
                    <>
                      <label
                        htmlFor={`cfg-${f.key}`}
                        className="block text-xs font-medium mb-1"
                      >
                        {f.label} {f.required ? "*" : ""}
                      </label>
                      <select
                        id={`cfg-${f.key}`}
                        value={String(cfgValues[f.key] ?? "")}
                        onChange={(e) =>
                          setCfgValues({
                            ...cfgValues,
                            [f.key]: e.target.value,
                          })
                        }
                        className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                      >
                        {f.options?.map((o) => (
                          <option key={o.value} value={o.value}>
                            {o.label}
                          </option>
                        ))}
                      </select>
                    </>
                  ) : (
                    <>
                      <label className="block text-xs font-medium mb-1">
                        {f.label} {f.required ? "*" : ""}
                      </label>
                      <input
                        type={f.input_type === "number" ? "number" : "text"}
                        required={f.required}
                        placeholder={f.placeholder || ""}
                        value={String(cfgValues[f.key] ?? "")}
                        onChange={(e) =>
                          setCfgValues({
                            ...cfgValues,
                            [f.key]:
                              f.input_type === "number"
                                ? Number(e.target.value)
                                : e.target.value,
                          })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </>
                  )}
                  {f.hint && (
                    <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                      {f.hint}
                    </p>
                  )}
                </div>
              ))}

              {/* Dynamic credential fields */}
              {currentTpl?.credential_fields.map((f) => (
                <div key={f.key}>
                  <label className="block text-xs font-medium mb-1">
                    {f.label} {f.required ? "*" : ""}
                  </label>
                  {f.input_type === "textarea" ? (
                    <textarea
                      rows={3}
                      required={f.required}
                      placeholder={f.placeholder || ""}
                      value={credValues[f.key] || ""}
                      onChange={(e) =>
                        setCredValues({
                          ...credValues,
                          [f.key]: e.target.value,
                        })
                      }
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                    />
                  ) : (
                    <input
                      type={f.input_type === "password" ? "password" : "text"}
                      {...(f.input_type === "password"
                        ? secretInputProps
                        : plainInputProps)}
                      required={f.required}
                      placeholder={f.placeholder || ""}
                      value={credValues[f.key] || ""}
                      onChange={(e) =>
                        setCredValues({
                          ...credValues,
                          [f.key]: e.target.value,
                        })
                      }
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                  )}
                  {f.hint && (
                    <p className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                      {f.hint}
                    </p>
                  )}
                </div>
              ))}

              {/* Execution mode (direct vs. site relay vs. agent local) */}
              {currentTpl?.supports_site_relay && (
                <div>
                  <label className="block text-xs font-medium mb-1">
                    {t("targets.connectionPath")}
                  </label>
                  <select
                    value={execMode}
                    onChange={(e) =>
                      setExecMode(e.target.value as "direct" | "site_relay")
                    }
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="direct">
                      {t("targets.directlyAutocertServerDirect")}
                    </option>
                    <option value="site_relay">
                      {t("targets.viaSiteRelayAgent")}
                    </option>
                  </select>
                </div>
              )}

              {(execMode === "site_relay" || execMode === "agent_local") &&
                (fittingAgents.length === 0 ? (
                  <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs space-y-2">
                    <p>
                      {t(
                        execMode === "site_relay"
                          ? "targets.noRelayAgent"
                          : "targets.noFittingAgent",
                      )}
                    </p>
                    <button
                      type="button"
                      onClick={() => navigate("targets", "agents")}
                      className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold cursor-pointer"
                    >
                      {t("targets.registerAgentNow")}
                    </button>
                  </div>
                ) : (
                  <div>
                    <label
                      htmlFor="target-agent"
                      className="block text-xs font-medium mb-1"
                    >
                      {t("targets.executingAgent")}
                    </label>
                    <select
                      id="target-agent"
                      value={selectedAgentId}
                      onChange={(e) => setSelectedAgentId(e.target.value)}
                      required
                      className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    >
                      <option value="">
                        {t("targets.selectRegisteredAgent")}
                      </option>
                      {fittingAgents.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({a.os_arch}
                          {a.is_site_relay ? " · Site-Relay" : ""})
                        </option>
                      ))}
                    </select>
                    {currentTpl?.type === "agent_windows_iis" &&
                      selectedAgentId && (
                        <div className="mt-2">
                          <IISSitePicker
                            agentId={selectedAgentId}
                            onPick={(c) => setCfgValues({ ...cfgValues, ...c })}
                          />
                        </div>
                      )}
                  </div>
                ))}

              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("targets.assignedCertificateOptional")}
                </label>
                <select
                  value={assignedCertId}
                  onChange={(e) => setAssignedCertId(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("targets.assignLaterTarget")}</option>
                  {activeCerts.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} ({c.common_name})
                    </option>
                  ))}
                </select>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                {t("targets.saveTarget")}
              </button>
            </form>
          </div>
        )}

        <div
          className={`${formOpen ? "lg:col-span-7" : "lg:col-span-12"} p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
            <h3 className="text-base font-bold">
              {t("targets.configuredTargetSystems")} ({targets.length})
            </h3>
            {targets.length > 0 && can("export_key") && (
              <button
                type="button"
                onClick={() => setShowForm(!showForm)}
                aria-expanded={showForm}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" aria-hidden="true" />{" "}
                {showForm ? t("monitoring.closeForm") : t("targets.addTarget")}
              </button>
            )}
          </div>
          {targets.length === 0 ? (
            <p className="text-sm text-slate-500">
              {t("targets.targetSystemConfiguredYet")}
            </p>
          ) : (
            <div className="space-y-3">
              {targets.map((tg) => (
                <div
                  key={tg.id}
                  className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-3"
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm flex items-center gap-2">
                        {tg.name}
                        <span className="px-2 py-0.5 rounded-full text-[11px] font-mono bg-sky-500/15 text-sky-700 dark:text-sky-300">
                          {tg.connector_type}
                        </span>
                        <span className="px-2 py-0.5 rounded-full text-[11px] bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                          {tg.execution_mode}
                        </span>
                      </div>
                      <div className="text-xs text-slate-600 dark:text-slate-400 mt-1">
                        {t("common.status2")}{" "}
                        <span className="font-mono">
                          {tg.last_deploy_status ||
                            t("targets.readyDeployedYet")}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => handleDeployTarget(tg.id)}
                        disabled={busy || !tg.assigned_cert_id}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                      >
                        <Play className="w-3.5 h-3.5" />{" "}
                        {t("targets.deployNow")}
                      </button>
                      {can("deploy_target") && (
                        <button
                          onClick={() => handleDeleteTarget(tg.id)}
                          disabled={busy}
                          aria-label={t("targets.deleteTarget")}
                          className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span className="text-xs text-slate-500">
                      {t("targets.certificate")}
                    </span>
                    <select
                      value={tg.assigned_cert_id || ""}
                      onChange={(e) => handleAssignCert(tg.id, e.target.value)}
                      className="flex-1 px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                    >
                      <option value="">{t("targets.assignCertificate")}</option>
                      {activeCerts.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.name} ({c.common_name})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
