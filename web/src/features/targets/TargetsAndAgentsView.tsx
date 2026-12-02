import React, { useEffect, useState } from "react";
import {
  Bot,
  Copy,
  Download,
  Play,
  Plus,
  Search,
  Server,
  ShieldCheck,
  Trash2,
  Wifi,
} from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import {
  AgentItem,
  CAItem,
  CertItem,
  TargetItem,
  TargetTemplate,
  apiRequest,
  asArray,
  downloadAuthorizedFile,
} from "../../api";
import { useI18n } from "../../i18n";
import { useConfirm } from "../../components/ConfirmDialog";
import { useCan } from "../../lib/permissions";

interface Props {
  tenantId: string;
  certs: CertItem[];
  cas: CAItem[];
  targets: TargetItem[];
  onRefresh: () => Promise<void>;
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function TargetsAndAgentsView({
  tenantId,
  certs,
  cas,
  targets,
  onRefresh,
  onFirewallChange,
  pushToast,
}: Props) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const [subTab, setSubTab] = useState<"targets" | "agents" | "scanner">("targets");
  const [busy, setBusy] = useState(false);

  const [templates, setTemplates] = useState<TargetTemplate[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);

  // Zielsystem-Formular
  const [selectedCategory, setSelectedCategory] = useState<"appliance" | "webserver_cloud" | "agent_local">("appliance");
  const [selectedType, setSelectedType] = useState<string>("fortigate");
  const [targetName, setTargetName] = useState("");
  const [execMode, setExecMode] = useState<"direct" | "site_relay" | "agent_local">("direct");
  const [selectedAgentId, setSelectedAgentId] = useState("");
  const [assignedCertId, setAssignedCertId] = useState("");
  const [cfgValues, setCfgValues] = useState<Record<string, string | number | boolean>>({});
  const [credValues, setCredValues] = useState<Record<string, string>>({});

  // Agent-Onboarding
  const [agentName, setAgentName] = useState("");
  const [agentHost, setAgentHost] = useState("");
  const [agentOS, setAgentOS] = useState("windows/amd64");
  const [agentRelay, setAgentRelay] = useState(false);
  const [agentCAId, setAgentCAId] = useState("");
  const [onboardingResult, setOnboardingResult] = useState<{
    agent: AgentItem;
    enroll_url: string;
    windows_command: string;
    linux_command: string;
    mtls_cert_pem?: string;
    mtls_key_pem?: string;
    mtls_chain_pem?: string;
  } | null>(null);

  // Live-TLS Scanner
  const [probeHost, setProbeHost] = useState("github.com");
  const [probePort, setProbePort] = useState(443);
  const [probeProto, setProbeProto] = useState("https");
  const [probeOut, setProbeOut] = useState<Record<string, unknown> | null>(null);

  const issuingCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");
  const activeCerts = certs.filter((c) => c.status !== "revoked");
  const filteredTemplates = templates.filter((t) => t.category === selectedCategory);
  const currentTpl = templates.find((t) => t.type === selectedType) || filteredTemplates[0];

  async function loadViewData() {
    try {
      const [tplList, agentList] = await Promise.all([
        apiRequest<TargetTemplate[]>("/api/v1/targets/templates"),
        apiRequest<AgentItem[]>("/api/v1/agents"),
      ]);
      const tpls = asArray(tplList);
      setTemplates(tpls);
      setAgents(asArray(agentList));
      if (tpls.length > 0 && !tpls.some((t) => t.type === selectedType)) {
        applyTemplateDefaults(tpls[0]);
      }
    } catch {
      // Beim ersten Render ignorieren
    }
  }

  useEffect(() => {
    void loadViewData();
  }, [tenantId]);

  function applyTemplateDefaults(tpl: TargetTemplate) {
    setSelectedType(tpl.type);
    setExecMode(tpl.default_mode);
    const defaults: Record<string, string | number | boolean> = {};
    for (const f of tpl.config_fields) {
      if (f.default_val !== undefined) {
        defaults[f.key] = f.default_val;
      } else if (f.input_type === "checkbox") {
        defaults[f.key] = false;
      }
    }
    setCfgValues(defaults);
    setCredValues({});
  }

  function handleCategoryChange(cat: "appliance" | "webserver_cloud" | "agent_local") {
    setSelectedCategory(cat);
    const first = templates.find((t) => t.category === cat);
    if (first) applyTemplateDefaults(first);
  }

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
        { method: "POST" }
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

  async function handleCreateAgent(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await apiRequest<NonNullable<typeof onboardingResult>>("/api/v1/agents", {
        method: "POST",
        body: {
          name: agentName,
          hostname: agentHost,
          os_arch: agentOS,
          is_site_relay: agentRelay,
          issuing_ca_id: agentCAId,
        },
      });
      setOnboardingResult(res);
      setAgentName("");
      setAgentHost("");
      pushToast("ok", t("targets.agentCreatedStartCommand", { name: res.agent.name }));
      onFirewallChange?.(t("targets.firewallHintAgent", { name: res.agent.name }));
      await loadViewData();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteAgent(id: string) {
    const name = agents.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: t("targets.deleteAgent"),
      message: t("targets.agentLongerSignTargets", { name }),
      confirmLabel: t("common.delete"),
      requireText: name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/agents/${id}`, { method: "DELETE" });
      pushToast("ok", t("targets.agentRemoved"));
      await loadViewData();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRunProbe(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<Record<string, unknown>>("/api/v1/monitoring/probe", {
        method: "POST",
        body: { host: probeHost, port: Number(probePort), protocol: probeProto },
      });
      setProbeOut(out);
      pushToast("ok", t("common.liveTlsCheckCompleted", { probeHost, probePort }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function downloadTextFile(filename: string, content: string) {
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      {/* Unter-Navigation */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold">{t("targets.rolloutAgentsLiveScanner")}</h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {t("targets.targetConnectorsZeroInbound")}
          </p>
        </div>
        <SubTabBar
          activeId={subTab}
          onChange={setSubTab}
          tabs={[
            {
              id: "targets",
              label: t("targets.targetsRollout"),
              count: targets.length,
              icon: <Server className="w-3.5 h-3.5" />,
            },
            {
              id: "agents",
              label: t("targets.agentsSiteRelay"),
              count: agents.length,
              icon: <Bot className="w-3.5 h-3.5" />,
            },
            {
              id: "scanner",
              label: t("targets.liveTlsScanner"),
              icon: <Search className="w-3.5 h-3.5" />,
              // Der Scanner lässt den Server beliebige Hosts anwählen und erfordert die Berechtigung "probe".
              hidden: !can("probe"),
            },
          ]}
        />
      </div>

      {/* ==================== 1. ZIELSYSTEME & ROLLOUT ==================== */}
      {subTab === "targets" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Plus className="w-4 h-4 text-sky-500" /> {t("targets.connectNewTargetSystem")}
            </h3>

            {/* Kategorie-Wahl */}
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
                <label className="block text-xs font-medium mb-1">{t("targets.systemTemplate")}</label>
                <select
                  value={currentTpl?.type || ""}
                  onChange={(e) => {
                    const found = templates.find((t) => t.type === e.target.value);
                    if (found) applyTemplateDefaults(found);
                  }}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  {filteredTemplates.map((t) => (
                    <option key={t.type} value={t.type}>
                      {t.name}
                    </option>
                  ))}
                </select>
                {currentTpl && (
                  <p className="text-xs text-slate-600 dark:text-slate-400 mt-1.5">{currentTpl.description}</p>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">{t("common.name2")}</label>
                <input
                  value={targetName}
                  onChange={(e) => setTargetName(e.target.value)}
                  required
                  placeholder={t("targets.eGFw01Pve01")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>

              {/* Dynamische Config-Felder */}
              {currentTpl?.config_fields.map((f) => (
                <div key={f.key}>
                  {f.input_type === "checkbox" ? (
                    <label className="flex items-center gap-2 text-xs font-medium cursor-pointer py-1">
                      <input
                        type="checkbox"
                        checked={Boolean(cfgValues[f.key])}
                        onChange={(e) => setCfgValues({ ...cfgValues, [f.key]: e.target.checked })}
                      />
                      {f.label}
                    </label>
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
                            [f.key]: f.input_type === "number" ? Number(e.target.value) : e.target.value,
                          })
                        }
                        className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                      />
                    </>
                  )}
                </div>
              ))}

              {/* Dynamische Credential-Felder */}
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
                      onChange={(e) => setCredValues({ ...credValues, [f.key]: e.target.value })}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                    />
                  ) : (
                    <input
                      type={f.input_type === "password" ? "password" : "text"}
                      required={f.required}
                      placeholder={f.placeholder || ""}
                      value={credValues[f.key] || ""}
                      onChange={(e) => setCredValues({ ...credValues, [f.key]: e.target.value })}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                    />
                  )}
                </div>
              ))}

              {/* Ausführungsmodus (Direkt vs. Site-Relay vs. Agent-Local) */}
              {currentTpl?.supports_site_relay && (
                <div>
                  <label className="block text-xs font-medium mb-1">{t("targets.connectionPath")}</label>
                  <select
                    value={execMode}
                    onChange={(e) => setExecMode(e.target.value as "direct" | "site_relay")}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="direct">{t("targets.directlyAutocertServerDirect")}</option>
                    <option value="site_relay">{t("targets.viaSiteRelayAgent")}</option>
                  </select>
                </div>
              )}

              {(execMode === "site_relay" || execMode === "agent_local") && (
                <div>
                  <label className="block text-xs font-medium mb-1">{t("targets.executingAgent")}</label>
                  <select
                    value={selectedAgentId}
                    onChange={(e) => setSelectedAgentId(e.target.value)}
                    required
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="">{t("targets.selectRegisteredAgent")}</option>
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name} ({a.os_arch} {a.is_site_relay ? "· Site-Relay" : ""})
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium mb-1">{t("targets.assignedCertificateOptional")}</label>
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

          <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">{t("targets.configuredTargetSystems")} ({targets.length})</h3>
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
                          {t("common.status2")} <span className="font-mono">{tg.last_deploy_status || t("targets.readyDeployedYet")}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => handleDeployTarget(tg.id)}
                          disabled={busy || !tg.assigned_cert_id}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                        >
                          <Play className="w-3.5 h-3.5" /> {t("targets.deployNow")}
                        </button>
                        {can("deploy_target") && (
                        <button
                          onClick={() => handleDeleteTarget(tg.id)}
                          disabled={busy}
                          className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
)}
                      </div>
                    </div>

                    <div className="flex items-center gap-2">
                      <span className="text-xs text-slate-500">{t("targets.certificate")}</span>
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
      )}

      {/* ==================== 2. AGENTEN & SITE-RELAY ==================== */}
      {subTab === "agents" && (
        <div className="space-y-6">
          {/* Grafische Agenten-Erklärung (Lokal vs. Site-Relay) */}
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-bold flex items-center gap-2">
                  <Bot className="w-4 h-4 text-sky-500" />
                  {t("targets.howDoesAutocertAgent")}
                </h3>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  {t("targets.zeroInboundPrincipleAgent")}
                </p>
              </div>
              <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                {t("targets.outbound8446HttpsMtls")}
              </span>
            </div>

            <div className="overflow-x-auto">
              <svg viewBox="0 0 920 190" className="w-full min-w-[680px] h-auto select-none">
                <defs>
                  <marker id="agArrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                    <path d="M0,0 L8,4 L0,8 Z" fill="#0284c7" />
                  </marker>
                  <marker id="agArrowPurple" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                    <path d="M0,0 L8,4 L0,8 Z" fill="#9333ea" />
                  </marker>
                </defs>

                {/* AutoCert Core */}
                <rect x="16" y="34" width="210" height="122" rx="14" className="fill-sky-50 dark:fill-sky-950/40 stroke-sky-500" strokeWidth="1.8" />
                <text x="32" y="62" className="fill-sky-800 dark:fill-sky-200 text-[13px] font-bold">AutoCert Core Server</text>
                <text x="32" y="82" className="fill-slate-600 dark:fill-slate-400 text-[11px] font-mono">:8446 Agent / mTLS API</text>
                <rect x="32" y="98" width="178" height="42" rx="8" className="fill-white dark:fill-slate-900 stroke-sky-400/60" />
                <text x="42" y="116" className="fill-slate-800 dark:fill-slate-200 text-[10px] font-semibold">
                  {t("targets.jobQueueVault")}
                </text>
                <text x="42" y="131" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
                  {t("targets.signedEncrypted")}
                </text>

                {/* Mode A: Lokaler Agent */}
                <rect x="330" y="14" width="270" height="72" rx="12" className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70" strokeWidth="1.5" />
                <text x="346" y="36" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">
                  {t("targets.modeLocalServerAgent")}
                </text>
                <text x="346" y="54" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
                  {t("targets.runsDirectlyWindowsDc")}
                </text>
                <text x="346" y="70" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
                  {t("targets.importsCertStoreReloads")}
                </text>

                {/* Mode B: Site-Relay */}
                <rect x="330" y="104" width="270" height="72" rx="12" className="fill-purple-50/70 dark:fill-purple-950/20 stroke-purple-500/70" strokeWidth="1.5" />
                <text x="346" y="126" className="fill-purple-800 dark:fill-purple-300 text-[12px] font-bold">
                  {t("targets.modeBSiteRelay")}
                </text>
                <text x="346" y="144" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
                  {t("targets.oneAgentPerRemote")}
                </text>
                <text x="346" y="160" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
                  {t("targets.pushesInsideCustomerLan")}
                </text>

                {/* LAN Targets */}
                <rect x="688" y="104" width="216" height="72" rx="12" className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700" strokeWidth="1.5" />
                <text x="704" y="127" className="fill-slate-800 dark:fill-slate-200 text-[11px] font-bold">
                  {t("targets.targetsCustomerLan")}
                </text>
                <text x="704" y="146" className="fill-slate-600 dark:fill-slate-400 text-[10px]">• FortiGate / Sophos / NetScaler</text>
                <text x="704" y="162" className="fill-slate-600 dark:fill-slate-400 text-[10px]">• Synology / Proxmox / ESXi / SSH</text>

                {/* Arrows: Agent -> Core (outbound poll) */}
                <line x1="330" y1="50" x2="230" y2="74" stroke="#0284c7" strokeWidth="2" markerEnd="url(#agArrow)" />
                <line x1="330" y1="140" x2="230" y2="118" stroke="#0284c7" strokeWidth="2" markerEnd="url(#agArrow)" />
                <text x="242" y="54" className="fill-sky-700 dark:fill-sky-300 text-[10px] font-mono">mTLS Poll</text>
                <text x="242" y="144" className="fill-sky-700 dark:fill-sky-300 text-[10px] font-mono">mTLS Poll</text>

                {/* Arrow: Site-Relay -> LAN Targets */}
                <line x1="600" y1="140" x2="684" y2="140" stroke="#9333ea" strokeWidth="2" markerEnd="url(#agArrowPurple)" />
                <text x="610" y="131" className="fill-purple-700 dark:fill-purple-300 text-[10px] font-mono">LAN Push</text>
              </svg>
            </div>
          </div>

          {/* Binary Download Leiste */}
          <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-bold flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-emerald-500" /> {t("targets.precompiledAutocertAgentBinaries")}
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                {t("targets.inboundFirewallPortsRequired")}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() =>
                  downloadAuthorizedFile(
                    "/api/v1/agents/releases/autocert-agent-windows-amd64.exe",
                    "autocert-agent-windows-amd64.exe"
                  ).catch((err) => pushToast("err", (err as Error).message))
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> Windows Agent (.exe)
              </button>
              <button
                onClick={() =>
                  downloadAuthorizedFile(
                    "/api/v1/agents/releases/autocert-agent-linux-amd64",
                    "autocert-agent-linux-amd64"
                  ).catch((err) => pushToast("err", (err as Error).message))
                }
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-white text-xs font-semibold cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> Linux Agent (amd64)
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
              <h3 className="text-base font-bold">{t("targets.oneClickAgentOnboarding")}</h3>
              <form onSubmit={handleCreateAgent} className="space-y-3">
                <input
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                  required
                  placeholder={t("targets.agentNameEG")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
                <div className="grid grid-cols-2 gap-3">
                  <input
                    value={agentHost}
                    onChange={(e) => setAgentHost(e.target.value)}
                    placeholder="Hostname / FQDN"
                    className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                  <select
                    value={agentOS}
                    onChange={(e) => setAgentOS(e.target.value)}
                    className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="windows/amd64">Windows Server (amd64)</option>
                    <option value="linux/amd64">Linux (amd64)</option>
                  </select>
                </div>
                <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
                  <input
                    type="checkbox"
                    checked={agentRelay}
                    onChange={(e) => setAgentRelay(e.target.checked)}
                  />
                  {t("targets.enableSiteRelayRuns")}
                </label>
                <div>
                  <label className="block text-xs font-medium mb-1">
                    {t("targets.mtlsClientCertificateIssuing")}
                  </label>
                  <select
                    value={agentCAId}
                    required
                    onChange={(e) => setAgentCAId(e.target.value)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  >
                    <option value="">{t("targets.selectCaAgentCertificate")}</option>
                    {issuingCAs.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.common_name} ({c.slug})
                      </option>
                    ))}
                  </select>
                </div>
                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                >
                  {t("targets.registerAgentGenerateStart")}
                </button>
              </form>

              {onboardingResult && (
                <div className="p-4 rounded-xl bg-slate-950 text-slate-100 space-y-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-emerald-400">{t("targets.startCommand")}{onboardingResult.agent.name})</span>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(
                          agentOS.startsWith("windows")
                            ? onboardingResult.windows_command
                            : onboardingResult.linux_command
                        );
                        pushToast("ok", t("targets.startCommandCopied"));
                      }}
                      className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 cursor-pointer"
                    >
                      <Copy className="w-3 h-3" /> {t("targets.copy")}
                    </button>
                  </div>
                  <pre className="overflow-x-auto text-sky-300 whitespace-pre-wrap">
                    {agentOS.startsWith("windows")
                      ? onboardingResult.windows_command
                      : onboardingResult.linux_command}
                  </pre>
                  {onboardingResult.mtls_cert_pem && (
                    <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800">
                      <button
                        onClick={() => downloadTextFile("agent.crt", onboardingResult.mtls_cert_pem!)}
                        className="px-2.5 py-1 rounded bg-sky-700 hover:bg-sky-600 cursor-pointer"
                      >
                        agent.crt
                      </button>
                      {onboardingResult.mtls_key_pem && (
                        <button
                          onClick={() => downloadTextFile("agent.key", onboardingResult.mtls_key_pem!)}
                          className="px-2.5 py-1 rounded bg-amber-700 hover:bg-amber-600 cursor-pointer"
                        >
                          agent.key
                        </button>
                      )}
                      {onboardingResult.mtls_chain_pem && (
                        <button
                          onClick={() => downloadTextFile("ca.crt", onboardingResult.mtls_chain_pem!)}
                          className="px-2.5 py-1 rounded bg-slate-700 hover:bg-slate-600 cursor-pointer"
                        >
                          ca.crt
                        </button>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>

            <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-bold mb-3">{t("targets.registeredAgents")}{agents.length})</h3>
              {agents.length === 0 ? (
                <p className="text-sm text-slate-500">{t("targets.agentRegisteredTenantYet")}</p>
              ) : (
                <div className="space-y-3">
                  {agents.map((a) => (
                    <div
                      key={a.id}
                      className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                    >
                      <div>
                        <div className="font-semibold text-sm flex items-center gap-2">
                          <Wifi
                            className={`w-3.5 h-3.5 ${
                              a.status === "online" ? "text-emerald-500" : "text-amber-500"
                            }`}
                          />
                          {a.name}
                          {a.is_site_relay && (
                            <span className="px-2 py-0.5 rounded-full text-[11px] bg-purple-500/15 text-purple-700 dark:text-purple-300">
                              Site-Relay
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-slate-600 dark:text-slate-400 font-mono mt-1">
                          ID: {a.id} · {a.os_arch} {a.version ? `· v${a.version}` : ""}
                        </div>
                        <div className="text-xs text-slate-500 mt-0.5">
                          {t("common.status2")} {a.status} {a.last_seen_at ? `· Zuletzt gesehen: ${a.last_seen_at.slice(0, 19).replace("T", " ")}` : ""}
                        </div>
                      </div>
                      {can("manage_pki") && (
                      <button
                        onClick={() => handleDeleteAgent(a.id)}
                        disabled={busy}
                        className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-500 cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
)}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ==================== 3. LIVE-TLS SCANNER ==================== */}
      {subTab === "scanner" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-lg font-bold mb-1 flex items-center gap-2">
              <Search className="w-4 h-4 text-sky-400" /> {t("targets.liveTlsStarttlsLdaps")}
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mb-4">
              {t("targets.checksRealTimeDelivered")}
            </p>
            <form onSubmit={handleRunProbe} className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <input
                  value={probeHost}
                  onChange={(e) => setProbeHost(e.target.value)}
                  placeholder="github.com"
                  required
                  className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <input
                  type="number"
                  value={probePort}
                  onChange={(e) => setProbePort(Number(e.target.value))}
                  required
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              <select
                value={probeProto}
                onChange={(e) => setProbeProto(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="https">HTTPS / SSL-VPN / Web (443, 8443, 10443)</option>
                <option value="ldaps">Active Directory LDAPS (636)</option>
                <option value="smtp_starttls">{t("targets.mailServerSmtpStarttls")}</option>
                <option value="imaps">IMAPS (993)</option>
                <option value="rdp_tls">{t("targets.microsoftRdpTerminalServer")}</option>
              </select>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
              >
                {t("targets.checkEndpointLiveNow")}
              </button>
            </form>
          </div>

          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-lg font-bold mb-3">{t("targets.liveMeasurementResult")}</h3>
            {probeOut ? (
              <pre className="p-4 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">
                {JSON.stringify(probeOut, null, 2)}
              </pre>
            ) : (
              <p className="text-sm text-slate-500">
                {t("targets.clickCheckEndpointLive")} <code>github.com:443</code>).
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
