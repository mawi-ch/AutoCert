import React, { useEffect, useState } from "react";
import { Bot, Download, Plus, RefreshCw, ShieldCheck, Trash2, Wifi } from "lucide-react";
import { apiRequest, downloadAuthorizedFile, type AgentItem, type AgentUpdateSettings } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useTargetsCtx } from "../TargetsContext";
import { useApp } from "../../../app/AppContext";
import { fmtTimestamp } from "../../vault/CertInspectPanel";
import { AgentInstallSteps, registerAgent, type AgentOnboarding } from "../AgentInstallSteps";
import { Button, buttonClass } from "../../../components/ui/Button";
import { SidePanel } from "../../../components/ui/SidePanel";
import { ListPanel, listRow } from "../../../components/ui/ListPanel";
import { AgentUpdatePolicy } from "../AgentUpdatePolicy";

const field = "w-full min-w-0 h-9 px-3 rounded-lg bg-inset border border-line-strong text-sm font-normal";

export function AgentsTab() {
  const { t, lang } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { navigate, subTab, selectedTenantId } = useApp();
  const {
    cas,
    onRefresh,
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
    agents,
    loadViewData,
  } = useTargetsCtx();
  // Agent-Onboarding
  const [agentName, setAgentName] = useState("");
  const [agentHost, setAgentHost] = useState("");
  const [agentOS, setAgentOS] = useState("windows/amd64");
  const [agentRelay, setAgentRelay] = useState(false);
  const [agentCAId, setAgentCAId] = useState("");
  const [onboardingResult, setOnboardingResult] = useState<AgentOnboarding | null>(null);
  const [panelOpen, setPanelOpen] = useState(false);
  const [updateSettings, setUpdateSettings] = useState<AgentUpdateSettings | null>(null);
  useEffect(() => {
    setUpdateSettings(null);
    if (!selectedTenantId) return;
    const ac = new AbortController();
    apiRequest<AgentUpdateSettings>("/api/v1/agent-updates", { signal: ac.signal })
      .then(setUpdateSettings)
      .catch(() => undefined); // without a tenant or on old servers the section simply stays hidden
    return () => ac.abort();
  }, [selectedTenantId]);
  const updatable = agents.filter((a) => a.updatable);
  // #/targets/agents/new (from "New") opens the registration directly.
  useEffect(() => {
    if (subTab !== "agents/new") return;
    setPanelOpen(true);
    navigate("targets", "agents");
  }, [subTab, navigate]);
  const closePanel = () => {
    setPanelOpen(false);
    setOnboardingResult(null);
  };
  const issuingCAs = cas.filter(
    (c) => c.ca_type !== "root" && c.status === "active",
  );
  // If there is only one matching CA, nobody has to choose.
  const caId = agentCAId || (issuingCAs.length === 1 ? issuingCAs[0].id : "");
  const downloadBinary = (file: string) =>
    downloadAuthorizedFile(`/api/v1/agents/releases/${file}`, file).catch(
      (err) => pushToast("err", (err as Error).message),
    );
  async function handleCreateAgent(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await registerAgent({
        name: agentName,
        hostname: agentHost,
        os_arch: agentOS,
        is_site_relay: agentRelay,
        issuing_ca_id: caId,
      });
      setOnboardingResult(res);
      setAgentName("");
      setAgentHost("");
      pushToast(
        "ok",
        t("targets.agentCreatedStartCommand", { name: res.agent.name }),
      );
      onFirewallChange?.(
        t("targets.firewallHintAgent", { name: res.agent.name }),
      );
      await loadViewData();
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleUpdateAgent(a: AgentItem) {
    const decision = await confirm({
      title: t("targets.agentUpdateConfirmTitle"),
      message: t("targets.agentUpdateConfirm", { name: a.name, version: updateSettings?.server_version ?? "" }),
      confirmLabel: t("targets.agentUpdate"),
      danger: false,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/agents/${a.id}/update`, { method: "POST" });
      pushToast("ok", t("targets.agentUpdateQueued", { name: a.name }));
      await loadViewData();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleUpdateAll() {
    const decision = await confirm({
      title: t("targets.agentUpdateAllConfirmTitle"),
      message: t("targets.agentUpdateAllConfirm", { count: updatable.length, version: updateSettings?.server_version ?? "" }),
      confirmLabel: t("targets.agentUpdateAll"),
      danger: false,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      const res = await apiRequest<{ started: number; skipped: number }>("/api/v1/agents/update-all", { method: "POST" });
      pushToast(res.skipped > 0 ? "err" : "ok", t("targets.agentUpdateAllQueued", { started: res.started, skipped: res.skipped }));
      await loadViewData();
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
  return (
    <>
      <div className="space-y-6">
        {panelOpen && (
          <SidePanel title={t("targets.connectAgentNew")} onClose={closePanel}>
            <div className="space-y-5">
            <form onSubmit={handleCreateAgent} className="space-y-3">
              <label className="block text-xs font-medium">
                {t("common.name")}
                <input
                  value={agentName}
                  onChange={(e) => setAgentName(e.target.value)}
                  required
                  placeholder={t("targets.agentNameEG")}
                  className={`${field} mt-1`}
                />
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <label className="block text-xs font-medium min-w-0">
                  {t("targets.connectAgentHost")}
                  <input
                    value={agentHost}
                    onChange={(e) => setAgentHost(e.target.value)}
                    className={`${field} mt-1`}
                  />
                </label>
                <label className="block text-xs font-medium min-w-0">
                  {t("targets.connectAgentOs")}
                  <select value={agentOS} onChange={(e) => setAgentOS(e.target.value)} className={`${field} mt-1`}>
                    <option value="windows/amd64">Windows Server (amd64)</option>
                    <option value="linux/amd64">Linux (amd64)</option>
                    <option value="linux/arm64">Linux (arm64)</option>
                  </select>
                </label>
              </div>
              <label className="flex items-center gap-2 text-xs font-medium cursor-pointer">
                <input
                  type="checkbox"
                  checked={agentRelay}
                  onChange={(e) => setAgentRelay(e.target.checked)}
                />
                {t("targets.enableSiteRelayRuns")}
              </label>
              {issuingCAs.length === 0 ? (
                <div className="p-3 rounded-xl bg-warn/10 border border-warn/30 text-xs space-y-2">
                  <p>{t("targets.noIssuingCa")}</p>
                  <Button variant="primary" size="sm" onClick={() => navigate("pki", "sub")}>
                    {t("targets.noIssuingCaAction")}
                  </Button>
                </div>
              ) : (
                issuingCAs.length > 1 && (
                  <div>
                    <label
                      htmlFor="agent-ca"
                      className="block text-xs font-medium mb-1"
                    >
                      {t("targets.mtlsClientCertificateIssuing")}
                    </label>
                    <select
                      id="agent-ca"
                      value={caId}
                      required
                      onChange={(e) => setAgentCAId(e.target.value)}
                      className={field}
                    >
                      <option value="">
                        {t("targets.selectCaAgentCertificate")}
                      </option>
                      {issuingCAs.map((c) => (
                        <option key={c.id} value={c.id}>
                          {c.common_name} ({c.slug})
                        </option>
                      ))}
                    </select>
                  </div>
                )
              )}
              <button
                type="submit"
                disabled={busy || !caId}
                className={`${buttonClass("primary")} w-full`}
              >
                {t("targets.registerAgentGenerateStart")}
              </button>
            </form>

            {onboardingResult && <AgentInstallSteps result={onboardingResult} onError={(m) => pushToast("err", m)} />}
            </div>
          </SidePanel>
        )}

        <ListPanel
          title={t("targets.registeredAgents", { count: agents.length })}
          action={
            <div className="flex flex-wrap gap-2 justify-end">
              {can("manage_pki") && updatable.length > 0 && (
                <Button variant="secondary" size="sm" onClick={handleUpdateAll} disabled={busy}>
                  <RefreshCw className="w-4 h-4" aria-hidden="true" /> {t("targets.agentUpdateAll")}
                </Button>
              )}
              <Button variant="primary" size="sm" onClick={() => setPanelOpen(true)}>
                <Plus className="w-4 h-4" aria-hidden="true" /> {t("targets.connectAgentNew")}
              </Button>
            </div>
          }
          empty={agents.length === 0 ? <p>{t("targets.agentRegisteredTenantYet")}</p> : undefined}
        >
          {agents.map((a) => {
            const word = agentWord(a);
            return (
              <li key={a.id} className={`${listRow} flex items-center justify-between gap-4`}>
                <div className="min-w-0">
                  <div className="font-semibold text-sm flex items-center gap-2">
                    <Wifi
                      className={`w-3.5 h-3.5 ${word === "targets.agentOnline" ? "text-ok-ink" : "text-warn-ink"}`}
                      aria-hidden="true"
                    />
                    {a.name}
                    {a.is_site_relay && (
                      <span className="px-2 py-0.5 rounded-full text-[11px] bg-purple-500/15 text-purple-700 dark:text-purple-300">
                        Site-Relay
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-ink-muted mt-1">
                    {t(word)}
                    {a.last_seen_at && !a.last_seen_at.startsWith("0001-")
                      ? ` · ${t("targets.lastSeen", { time: fmtTimestamp(a.last_seen_at, lang).local })}`
                      : ""}
                    {" · "}
                    {a.os_arch}
                    {a.version ? ` · v${a.version}` : ""}
                  </div>
                  {a.mtls_not_after && (
                    <div
                      className={`text-xs mt-0.5 ${Date.parse(a.mtls_not_after) - Date.now() < 30 * 86400000 ? "text-warn-ink font-semibold" : "text-ink-faint"}`}
                    >
                      {t("targets.mtlsValidUntil", {
                        date: fmtTimestamp(a.mtls_not_after, lang).local,
                      })}
                    </div>
                  )}
                  {a.jobs?.open || a.jobs?.failed ? (
                    <div className="text-xs mt-0.5 text-ink-faint">
                      {a.jobs.open > 0 && t("targets.agentJobsOpen", { count: a.jobs.open })}
                      {a.jobs.open > 0 && a.jobs.failed > 0 && " · "}
                      {a.jobs.failed > 0 && (
                        <span className="text-bad-ink">
                          {t("targets.agentJobsFailed", { count: a.jobs.failed })}
                        </span>
                      )}
                    </div>
                  ) : null}
                  {a.update?.state === "pending" ? (
                    <div className="text-xs mt-0.5 text-accent-ink">
                      {t("targets.agentUpdateRunning", { version: a.update.version })}
                    </div>
                  ) : (
                    a.outdated && (
                      <div className="text-xs mt-0.5 text-warn-ink break-words">
                        {t("targets.agentOutdated")}
                        {a.update_hint ? ` · ${a.update_hint}` : ""}
                      </div>
                    )
                  )}
                  {a.update?.state === "failed" && a.update_error && (
                    <div className="text-xs mt-0.5 text-bad-ink break-words">
                      {t("targets.agentUpdateFailed", { reason: a.update_error })}
                    </div>
                  )}
                  <div className="text-[11px] text-ink-faint font-mono mt-0.5 break-all">{a.id}</div>
                </div>
                {can("manage_pki") && (
                  <div className="flex items-center gap-1 shrink-0">
                    {a.updatable && (
                      <Button variant="secondary" size="sm" onClick={() => handleUpdateAgent(a)} disabled={busy}>
                        <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" /> {t("targets.agentUpdate")}
                      </Button>
                    )}
                    <button
                      type="button"
                      onClick={() => handleDeleteAgent(a.id)}
                      disabled={busy}
                      aria-label={t("targets.deleteAgent")}
                      className="p-1.5 rounded-lg hover:bg-bad/20 text-bad-ink cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                )}
              </li>
            );
          })}
        </ListPanel>

        {updateSettings && agents.length > 0 && (
          <AgentUpdatePolicy
            settings={updateSettings}
            onSaved={setUpdateSettings}
            busy={busy}
            setBusy={setBusy}
            pushToast={pushToast}
          />
        )}

        {/* Binary download bar */}
        <div className="px-5 py-4 rounded-xl bg-surface border border-line flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-ok-ink" />{" "}
              {t("targets.precompiledAutocertAgentBinaries")}
            </h3>
            <p className="text-xs text-ink-muted mt-0.5">
              {t("targets.inboundFirewallPortsRequired")}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => downloadBinary("autocert-agent-windows-amd64.exe")}
              className={buttonClass("secondary", "sm")}
            >
              <Download className="w-3.5 h-3.5" /> Windows Agent (.exe)
            </button>
            <button
              type="button"
              onClick={() => downloadBinary("autocert-agent-linux-amd64")}
              className={buttonClass("secondary", "sm")}
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" /> Linux
              Agent (amd64)
            </button>
            <button
              type="button"
              onClick={() => downloadBinary("autocert-agent-linux-arm64")}
              className={buttonClass("secondary", "sm")}
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" /> Linux
              Agent (arm64)
            </button>
          </div>
        </div>

        {/* Graphic agent explanation (local vs. site relay) */}
        <details
          open={agents.length === 0}
          className="group px-5 py-4 rounded-xl bg-surface border border-line space-y-4"
        >
          <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer list-none">
            <div>
              <h3 className="text-base font-bold flex items-center gap-2">
                <Bot className="w-4 h-4 text-accent-ink" />
                {t("targets.howDoesAutocertAgent")}
              </h3>
              <p className="text-xs text-ink-muted mt-0.5">
                {t("targets.zeroInboundPrincipleAgent")}
              </p>
            </div>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-ok/15 text-ok-ink">
              {t("targets.outbound8446HttpsMtls")}
            </span>
          </summary>

          <div className="overflow-x-auto">
            <svg
              viewBox="0 0 920 190"
              className="w-full min-w-[680px] h-auto select-none"
            >
              <defs>
                <marker
                  id="agArrow"
                  markerWidth="8"
                  markerHeight="8"
                  refX="7"
                  refY="4"
                  orient="auto"
                >
                  <path d="M0,0 L8,4 L0,8 Z" fill="#0284c7" />
                </marker>
                <marker
                  id="agArrowPurple"
                  markerWidth="8"
                  markerHeight="8"
                  refX="7"
                  refY="4"
                  orient="auto"
                >
                  <path d="M0,0 L8,4 L0,8 Z" fill="#9333ea" />
                </marker>
              </defs>

              {/* AutoCert Core */}
              <rect
                x="16"
                y="34"
                width="210"
                height="122"
                rx="14"
                className="fill-sky-50 dark:fill-sky-950/40 stroke-sky-500"
                strokeWidth="1.8"
              />
              <text
                x="32"
                y="62"
                className="fill-sky-800 dark:fill-sky-200 text-[13px] font-bold"
              >
                AutoCert Core Server
              </text>
              <text
                x="32"
                y="82"
                className="fill-slate-600 dark:fill-slate-400 text-[11px] font-mono"
              >
                :8446 Agent / mTLS API
              </text>
              <rect
                x="32"
                y="98"
                width="178"
                height="42"
                rx="8"
                className="fill-white dark:fill-slate-900 stroke-sky-400/60"
              />
              <text
                x="42"
                y="116"
                className="fill-slate-800 dark:fill-slate-200 text-[10px] font-semibold"
              >
                {t("targets.jobQueueVault")}
              </text>
              <text
                x="42"
                y="131"
                className="fill-slate-500 dark:fill-slate-400 text-[10px]"
              >
                {t("targets.signedEncrypted")}
              </text>

              {/* Mode A: Local agent */}
              <rect
                x="330"
                y="14"
                width="270"
                height="72"
                rx="12"
                className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70"
                strokeWidth="1.5"
              />
              <text
                x="346"
                y="36"
                className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold"
              >
                {t("targets.modeLocalServerAgent")}
              </text>
              <text
                x="346"
                y="54"
                className="fill-slate-700 dark:fill-slate-300 text-[10px]"
              >
                {t("targets.runsDirectlyWindowsDc")}
              </text>
              <text
                x="346"
                y="70"
                className="fill-slate-500 dark:fill-slate-400 text-[10px]"
              >
                {t("targets.importsCertStoreReloads")}
              </text>

              {/* Mode B: Site-Relay */}
              <rect
                x="330"
                y="104"
                width="270"
                height="72"
                rx="12"
                className="fill-purple-50/70 dark:fill-purple-950/20 stroke-purple-500/70"
                strokeWidth="1.5"
              />
              <text
                x="346"
                y="126"
                className="fill-purple-800 dark:fill-purple-300 text-[12px] font-bold"
              >
                {t("targets.modeBSiteRelay")}
              </text>
              <text
                x="346"
                y="144"
                className="fill-slate-700 dark:fill-slate-300 text-[10px]"
              >
                {t("targets.oneAgentPerRemote")}
              </text>
              <text
                x="346"
                y="160"
                className="fill-slate-500 dark:fill-slate-400 text-[10px]"
              >
                {t("targets.pushesInsideCustomerLan")}
              </text>

              {/* LAN Targets */}
              <rect
                x="688"
                y="104"
                width="216"
                height="72"
                rx="12"
                className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700"
                strokeWidth="1.5"
              />
              <text
                x="704"
                y="127"
                className="fill-slate-800 dark:fill-slate-200 text-[11px] font-bold"
              >
                {t("targets.targetsCustomerLan")}
              </text>
              <text
                x="704"
                y="146"
                className="fill-slate-600 dark:fill-slate-400 text-[10px]"
              >
                • FortiGate / Sophos / NetScaler
              </text>
              <text
                x="704"
                y="162"
                className="fill-slate-600 dark:fill-slate-400 text-[10px]"
              >
                • Synology / Proxmox / ESXi / SSH
              </text>

              {/* Arrows: Agent -> Core (outbound poll) */}
              <line
                x1="330"
                y1="50"
                x2="230"
                y2="74"
                stroke="#0284c7"
                strokeWidth="2"
                markerEnd="url(#agArrow)"
              />
              <line
                x1="330"
                y1="140"
                x2="230"
                y2="118"
                stroke="#0284c7"
                strokeWidth="2"
                markerEnd="url(#agArrow)"
              />
              <text
                x="242"
                y="54"
                className="fill-sky-700 dark:fill-sky-300 text-[10px] font-mono"
              >
                mTLS Poll
              </text>
              <text
                x="242"
                y="144"
                className="fill-sky-700 dark:fill-sky-300 text-[10px] font-mono"
              >
                mTLS Poll
              </text>

              {/* Arrow: Site-Relay -> LAN Targets */}
              <line
                x1="600"
                y1="140"
                x2="684"
                y2="140"
                stroke="#9333ea"
                strokeWidth="2"
                markerEnd="url(#agArrowPurple)"
              />
              <text
                x="610"
                y="131"
                className="fill-purple-700 dark:fill-purple-300 text-[10px] font-mono"
              >
                LAN Push
              </text>
            </svg>
          </div>
        </details>

      </div>
    </>
  );
}

/** Agent state in words; an agent without a heartbeat for 10 minutes counts as offline, as in the monitoring summary. */
function agentWord(a: AgentItem): "targets.agentPending" | "targets.agentOnline" | "targets.agentOffline" {
  if (a.status === "pending") return "targets.agentPending";
  const seen = a.last_seen_at ? Date.parse(a.last_seen_at) : NaN;
  return a.status === "online" && !(Date.now() - seen > 10 * 60_000) ? "targets.agentOnline" : "targets.agentOffline";
}
