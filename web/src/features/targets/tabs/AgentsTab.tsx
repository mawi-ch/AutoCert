import React, { useState } from "react";
import { Bot, Download, ShieldCheck, Trash2, Wifi } from "lucide-react";
import { AgentItem, apiRequest, downloadAuthorizedFile } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { useTargetsCtx } from "../TargetsContext";
import { useApp } from "../../../app/AppContext";
import { CopyButton } from "../../../components/CopyButton";
import { triggerTextDownload } from "../../../lib/download";
import { fmtTimestamp } from "../../vault/CertInspectPanel";

export function AgentsTab() {
  const { t, lang } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { navigate } = useApp();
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
  const [onboardingResult, setOnboardingResult] = useState<{
    agent: AgentItem;
    enroll_url: string;
    windows_command: string;
    linux_command: string;
    windows_script: string;
    linux_script: string;
    docker_compose?: string;
    mtls_cert_pem?: string;
    mtls_key_pem?: string;
    mtls_chain_pem?: string;
  } | null>(null);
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
      const res = await apiRequest<NonNullable<typeof onboardingResult>>(
        "/api/v1/agents",
        {
          method: "POST",
          body: {
            name: agentName,
            hostname: agentHost,
            os_arch: agentOS,
            is_site_relay: agentRelay,
            issuing_ca_id: caId,
          },
        },
      );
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
  function downloadTextFile(filename: string, content: string) {
    triggerTextDownload(filename, content);
  }
  return (
    <>
      <div className="space-y-6">
        {/* Graphic agent explanation (local vs. site relay) */}
        <details
          open={agents.length === 0}
          className="group p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4"
        >
          <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer list-none">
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

        {/* Binary download bar */}
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-bold flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-500" />{" "}
              {t("targets.precompiledAutocertAgentBinaries")}
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
              {t("targets.inboundFirewallPortsRequired")}
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={() => downloadBinary("autocert-agent-windows-amd64.exe")}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" /> Windows Agent (.exe)
            </button>
            <button
              type="button"
              onClick={() => downloadBinary("autocert-agent-linux-amd64")}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-white text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" /> Linux
              Agent (amd64)
            </button>
            <button
              type="button"
              onClick={() => downloadBinary("autocert-agent-linux-arm64")}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-white text-xs font-semibold cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" /> Linux
              Agent (arm64)
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
            <h3 className="text-base font-bold">
              {t("targets.oneClickAgentOnboarding")}
            </h3>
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
                  <option value="linux/arm64">Linux (arm64)</option>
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
              {issuingCAs.length === 0 ? (
                <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs space-y-2">
                  <p>{t("targets.noIssuingCa")}</p>
                  <button
                    type="button"
                    onClick={() => navigate("pki", "sub")}
                    className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-semibold cursor-pointer"
                  >
                    {t("targets.noIssuingCaAction")}
                  </button>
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
                      className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                className="w-full py-2.5 disabled:opacity-50 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
              >
                {t("targets.registerAgentGenerateStart")}
              </button>
            </form>

            {onboardingResult &&
              (() => {
                const isWin =
                  onboardingResult.agent.os_arch.startsWith("windows");
                const isArm = onboardingResult.agent.os_arch === "linux/arm64";
                const exe = isWin
                  ? "autocert-agent-windows-amd64.exe"
                  : isArm
                    ? "autocert-agent-linux-arm64"
                    : "autocert-agent-linux-amd64";
                const script = isWin ? "install-agent.ps1" : "install-agent.sh";
                const cmd = isWin
                  ? onboardingResult.windows_command
                  : onboardingResult.linux_command;
                const btn =
                  "inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold cursor-pointer";
                const dockerCmd = `chmod +x ${exe} && chmod 600 docker-compose.yml && docker compose up -d`;
                return (
                  <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/30 space-y-3 text-xs">
                    <p className="font-bold text-sm text-emerald-700 dark:text-emerald-300">
                      {t("targets.installTitle", {
                        name: onboardingResult.agent.name,
                      })}
                    </p>
                    <ol className="list-decimal pl-5 space-y-3">
                      <li className="space-y-1.5">
                        <p>{t("targets.installStep1")}</p>
                        <button
                          type="button"
                          onClick={() => downloadBinary(exe)}
                          className={btn}
                        >
                          <Download
                            className="w-3.5 h-3.5"
                            aria-hidden="true"
                          />{" "}
                          {exe}
                        </button>
                      </li>
                      <li className="space-y-1.5">
                        <p>{t("targets.installStep2")}</p>
                        <button
                          type="button"
                          onClick={() =>
                            downloadTextFile(
                              script,
                              isWin
                                ? onboardingResult.windows_script
                                : onboardingResult.linux_script,
                            )
                          }
                          className={btn}
                        >
                          <Download
                            className="w-3.5 h-3.5"
                            aria-hidden="true"
                          />{" "}
                          {script}
                        </button>
                      </li>
                      <li className="space-y-1.5">
                        <p>
                          {t(
                            isWin
                              ? "targets.installStep3Win"
                              : "targets.installStep3Linux",
                          )}
                        </p>
                        <div className="flex items-center gap-2 min-w-0">
                          <code className="flex-1 min-w-0 px-2 py-1.5 rounded-lg bg-slate-950 text-sky-300 font-mono [overflow-wrap:anywhere]">
                            {cmd}
                          </code>
                          <CopyButton text={cmd} />
                        </div>
                      </li>
                    </ol>
                    <p className="text-slate-600 dark:text-slate-400">
                      {t("targets.installDone")}
                    </p>
                    <p className="text-amber-700 dark:text-amber-300">
                      {t("targets.installKeyWarning")}
                    </p>
                    {/* Linux agent alternatively as a container: site relay or file drop into mounted folders. */}
                    {!isWin && onboardingResult.docker_compose && (
                      <details>
                        <summary className="cursor-pointer font-semibold">
                          {t("targets.dockerTitle")}
                        </summary>
                        <div className="pt-2 space-y-2">
                          <p>{t("targets.dockerHint")}</p>
                          <div className="flex flex-wrap gap-2">
                            <button
                              type="button"
                              onClick={() => downloadBinary(exe)}
                              className={btn}
                            >
                              <Download
                                className="w-3.5 h-3.5"
                                aria-hidden="true"
                              />{" "}
                              {exe}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                downloadTextFile(
                                  "docker-compose.yml",
                                  onboardingResult.docker_compose!,
                                )
                              }
                              className={btn}
                            >
                              <Download
                                className="w-3.5 h-3.5"
                                aria-hidden="true"
                              />{" "}
                              {"docker-compose.yml"}
                            </button>
                          </div>
                          <div className="flex items-center gap-2 min-w-0">
                            <code className="flex-1 min-w-0 px-2 py-1.5 rounded-lg bg-slate-950 text-sky-300 font-mono [overflow-wrap:anywhere]">
                              {dockerCmd}
                            </code>
                            <CopyButton text={dockerCmd} />
                          </div>
                          <p className="text-slate-600 dark:text-slate-400">
                            {t("targets.dockerLimits")}
                          </p>
                        </div>
                      </details>
                    )}
                    {onboardingResult.mtls_cert_pem && (
                      <details>
                        <summary className="cursor-pointer text-slate-600 dark:text-slate-400">
                          {t("targets.installSingleFiles")}
                        </summary>
                        <div className="flex flex-wrap gap-2 pt-2">
                          <button
                            type="button"
                            onClick={() =>
                              downloadTextFile(
                                "agent.crt",
                                onboardingResult.mtls_cert_pem!,
                              )
                            }
                            className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
                          >
                            agent.crt
                          </button>
                          {onboardingResult.mtls_key_pem && (
                            <button
                              type="button"
                              onClick={() =>
                                downloadTextFile(
                                  "agent.key",
                                  onboardingResult.mtls_key_pem!,
                                )
                              }
                              className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
                            >
                              agent.key
                            </button>
                          )}
                          {onboardingResult.mtls_chain_pem && (
                            <button
                              type="button"
                              onClick={() =>
                                downloadTextFile(
                                  "ca.crt",
                                  onboardingResult.mtls_chain_pem!,
                                )
                              }
                              className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
                            >
                              ca.crt
                            </button>
                          )}
                        </div>
                      </details>
                    )}
                  </div>
                );
              })()}
          </div>

          <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">
              {t("targets.registeredAgents", { count: agents.length })}
            </h3>
            {agents.length === 0 ? (
              <p className="text-sm text-slate-500">
                {t("targets.agentRegisteredTenantYet")}
              </p>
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
                          className={`w-3.5 h-3.5 ${a.status === "online" ? "text-emerald-500" : "text-amber-500"}`}
                        />
                        {a.name}
                        {a.is_site_relay && (
                          <span className="px-2 py-0.5 rounded-full text-[11px] bg-purple-500/15 text-purple-700 dark:text-purple-300">
                            Site-Relay
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-600 dark:text-slate-400 font-mono mt-1">
                        ID: {a.id} · {a.os_arch}{" "}
                        {a.version ? `· v${a.version}` : ""}
                      </div>
                      <div className="text-xs text-slate-500 mt-0.5">
                        {t("common.status2")} {a.status}{" "}
                        {a.last_seen_at && !a.last_seen_at.startsWith("0001-")
                          ? `· ${t("targets.lastSeen", { time: fmtTimestamp(a.last_seen_at, lang).local })}`
                          : ""}
                      </div>
                      {a.mtls_not_after && (
                        <div
                          className={`text-xs mt-0.5 ${Date.parse(a.mtls_not_after) - Date.now() < 30 * 86400000 ? "text-amber-600 dark:text-amber-400 font-semibold" : "text-slate-500"}`}
                        >
                          {t("targets.mtlsValidUntil", {
                            date: fmtTimestamp(a.mtls_not_after, lang).local,
                          })}
                        </div>
                      )}
                      {a.jobs?.open || a.jobs?.failed ? (
                        <div className="text-xs mt-0.5 text-slate-500">
                          {a.jobs.open > 0 &&
                            t("targets.agentJobsOpen", { count: a.jobs.open })}
                          {a.jobs.open > 0 && a.jobs.failed > 0 && " · "}
                          {a.jobs.failed > 0 && (
                            <span className="text-rose-600 dark:text-rose-400">
                              {t("targets.agentJobsFailed", {
                                count: a.jobs.failed,
                              })}
                            </span>
                          )}
                        </div>
                      ) : null}
                      {a.outdated && (
                        <div className="text-xs mt-0.5 text-amber-600 dark:text-amber-400">
                          {t("targets.agentOutdated")}
                        </div>
                      )}
                    </div>
                    {can("manage_pki") && (
                      <button
                        onClick={() => handleDeleteAgent(a.id)}
                        disabled={busy}
                        aria-label={t("targets.deleteAgent")}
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
    </>
  );
}
