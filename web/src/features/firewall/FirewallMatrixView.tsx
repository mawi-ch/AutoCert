import { useEffect, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, Download, Network, RefreshCw, ShieldCheck } from "lucide-react";
import { FirewallMatrix, FirewallRule, apiRequest, asArray } from "../../api";
import { useI18n } from "../../i18n";
import { useApp } from "../../app/AppContext";
import { RestartHint } from "../../components/RestartHint";

interface Props {
  tenantId: string;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function FirewallMatrixView({ tenantId, pushToast }: Props) {
  const { t } = useI18n();
  const { sys } = useApp();
  const [matrix, setMatrix] = useState<FirewallMatrix | null>(null);
  const [filterDir, setFilterDir] = useState<"all" | "inbound" | "outbound" | "site_relay">("all");
  const [busy, setBusy] = useState(false);

  async function loadMatrix() {
    setBusy(true);
    try {
      const res = await apiRequest<FirewallMatrix>("/api/v1/network/firewall-rules");
      setMatrix(res);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void loadMatrix();
  }, [tenantId]);

  const rules: FirewallRule[] = asArray(matrix?.rules).filter(
    (r) => filterDir === "all" || r.direction === filterDir
  );

  function exportCSV() {
    const header = ["ID", "Richtung", "Quelle", "Ziel", "Port/Protokoll", "Kategorie", "Zweck", "Status"];
    const rows = asArray(matrix?.rules).map((r) =>
      [r.id, r.direction, r.source, r.destination, r.port_proto, r.category, r.purpose, r.status]
        .map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`)
        .join(";")
    );
    const csv = "\uFEFF" + [header.join(";"), ...rows].join("\r\n");
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "autocert-firewall-rules.csv";
    a.click();
    URL.revokeObjectURL(url);
    pushToast("ok", t("firewall.firewallRuleListExported"));
  }

  const outboundPreview = asArray(matrix?.rules)
    .filter((r) => r.direction === "outbound")
    .slice(0, 4);
  const agentPreview = asArray(matrix?.rules)
    .filter((r) => r.direction === "inbound" && r.category.includes("Agent"))
    .slice(0, 2);

  return (
    <div className="space-y-6">
      <RestartHint />
      {/* KPI & Export bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="px-4 py-3 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">{t("firewall.inboundCore")}</div>
            <div className="text-xl font-bold text-sky-600 dark:text-sky-400">{matrix?.inbound_count ?? 3}</div>
          </div>
          <div className="px-4 py-3 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">{t("firewall.outboundServer")}</div>
            <div className="text-xl font-bold text-emerald-600 dark:text-emerald-400">{matrix?.outbound_count ?? 0}</div>
          </div>
          <div className="px-4 py-3 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">{t("firewall.siteRelayLan")}</div>
            <div className="text-xl font-bold text-purple-600 dark:text-purple-400">{matrix?.relay_count ?? 0}</div>
          </div>
          <div className="px-4 py-3 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-[11px] text-slate-500">{t("firewall.externalAgents")}</div>
            <div className="text-xl font-bold text-amber-600 dark:text-amber-400">{matrix?.agents_count ?? 0}</div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={loadMatrix}
            disabled={busy}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${busy ? "animate-spin" : ""}`} /> {t("firewall.recalculate")}
          </button>
          <button
            onClick={exportCSV}
            disabled={!matrix}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" /> {t("firewall.exportCsvRules")}
          </button>
        </div>
      </div>

      {/* Graphical network & firewall diagram (SVG) */}
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-base font-bold flex items-center gap-2">
            <Network className="w-4 h-4 text-sky-500" /> {t("firewall.graphicalNetworkPortArchitecture")}
          </h3>
          <div className="flex flex-wrap items-center gap-1.5">
            <span className={`px-2.5 py-1 rounded-full text-[11px] font-semibold ${matrix?.public_acme_enabled !== false ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500 line-through"}`}>
              Public ACME {matrix?.public_acme_enabled !== false ? t("common.on") : t("common.off")}
            </span>
            <span className={`px-2.5 py-1 rounded-full text-[11px] font-semibold ${matrix?.internal_pki_enabled !== false ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500 line-through"}`}>
              Internal PKI {matrix?.internal_pki_enabled !== false ? t("common.on") : t("common.off")}
            </span>
            <span className={`px-2.5 py-1 rounded-full text-[11px] font-semibold ${matrix?.win_ca_enabled ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500 line-through"}`}>
              Win-CA (:8445) {matrix?.win_ca_enabled ? t("common.on") : t("common.off")}
            </span>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              <ShieldCheck className="w-3.5 h-3.5" /> {t("firewall.n0InternetInbound")}
            </span>
          </div>
        </div>

        <div className="overflow-x-auto">
          <svg viewBox="0 0 980 300" className="w-full min-w-[740px] h-auto select-none">
            <defs>
              <marker id="arrowBlue" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#0284c7" />
              </marker>
              <marker id="arrowGreen" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#059669" />
              </marker>
              <marker id="arrowPurple" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#9333ea" />
              </marker>
            </defs>

            {/* Zone 1: Admin & internal clients */}
            <rect x="16" y="24" width="230" height="252" rx="16" className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700" strokeWidth="1.5" />
            <text x="32" y="50" className="fill-slate-800 dark:fill-slate-100 text-[13px] font-bold">{t("firewall.adminInternalNetworks")}</text>
            <rect x="30" y="68" width="202" height="44" rx="10" className="fill-white dark:fill-slate-900 stroke-sky-500/60" />
            <text x="42" y="87" className="fill-slate-800 dark:fill-slate-200 text-[11px] font-semibold">{t("firewall.adminWorkstationsCli")}</text>
            <text x="42" y="103" className="fill-sky-600 dark:fill-sky-400 text-[10px] font-mono">{t("firewall.ipAllowList8443")}</text>

            <rect x="30" y="122" width="202" height="44" rx="10" className="fill-white dark:fill-slate-900 stroke-amber-500/70" />
            <text x="42" y="140" className="fill-slate-800 dark:fill-slate-200 text-[11px] font-semibold">
              {t("firewall.externalAgentsRelays")} ({matrix?.agents_count ?? 0})
            </text>
            <text x="42" y="156" className="fill-amber-600 dark:fill-amber-400 text-[10px] font-mono">
              {agentPreview.length > 0 ? agentPreview[0].source.slice(0, 18) + " → :8446 mTLS" : t("firewall.outbound8446Mtls")}
            </text>

            <rect x="30" y="176" width="202" height="44" rx="10" className={matrix?.internal_pki_enabled !== false ? "fill-white dark:fill-slate-900 stroke-slate-400/60" : "fill-slate-200/60 dark:fill-slate-900/50 stroke-slate-400/40"} strokeDasharray={matrix?.internal_pki_enabled !== false ? "" : "4 3"} />
            <text x="42" y="195" className="fill-slate-800 dark:fill-slate-200 text-[11px] font-semibold">
              {t("firewall.crlOcspClients")} {matrix?.internal_pki_enabled === false ? `(${t("common.off").toUpperCase()})` : ""}
            </text>
            <text x="42" y="211" className="fill-slate-600 dark:fill-slate-400 text-[10px] font-mono">
              {matrix?.internal_pki_enabled !== false ? "Read-Only → :8080 HTTP" : t("firewall.moduleDisabled")}
            </text>

            <rect x="30" y="230" width="202" height="36" rx="10" className={matrix?.win_ca_enabled ? "fill-white dark:fill-slate-900 stroke-emerald-500" : "fill-slate-200/60 dark:fill-slate-900/50 stroke-slate-400/50"} strokeDasharray={matrix?.win_ca_enabled ? "" : "4 3"} />
            <text x="42" y="252" className="fill-slate-700 dark:fill-slate-300 text-[10px] font-mono">
              Win-CA (:8445) {matrix?.win_ca_enabled ? t("common.active") : t("firewall.offModular")}
            </text>

            {/* Zone 2: AutoCert Core */}
            <rect x="346" y="34" width="268" height="232" rx="18" className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500" strokeWidth="2" />
            <text x="366" y="64" className="fill-sky-800 dark:fill-sky-200 text-[14px] font-bold">AutoCert Core Server</text>
            <text x="366" y="82" className="fill-slate-600 dark:fill-slate-400 text-[11px] font-mono">{matrix?.server_host || "autocert-server"}</text>

            <rect x="366" y="100" width="228" height="34" rx="8" className="fill-white dark:fill-slate-900 stroke-sky-400/60" />
            <text x="378" y="121" className="fill-slate-800 dark:fill-slate-200 text-[11px] font-mono">
              {`${sys?.listeners.admin_https || ":8443"} Admin · ${sys?.listeners.enroll_acme || ":8444"} ACME `}{matrix?.public_acme_enabled === false && matrix?.internal_pki_enabled === false ? `(${t("common.off").toUpperCase()})` : ""}
            </text>

            <rect x="366" y="144" width="228" height="34" rx="8" className="fill-white dark:fill-slate-900 stroke-sky-400/60" />
            <text x="378" y="165" className="fill-slate-800 dark:fill-slate-200 text-[10px] font-mono">{`${(sys?.listeners.agent_mtls || ":8446")} Agent · ${(sys?.listeners.win_ca_https || ":8445")} Win-CA · ${(sys?.listeners.crl_ocsp_http || ":8080")} CRL`}</text>

            <rect x="366" y="192" width="228" height="54" rx="10" className="fill-emerald-500/10 stroke-emerald-500/50" />
            <text x="378" y="214" className="fill-emerald-800 dark:fill-emerald-300 text-[11px] font-semibold">SQLite + Envelope Vault</text>
            <text x="378" y="232" className="fill-slate-600 dark:fill-slate-400 text-[10px]">{t("firewall.tenantIsolationAudit")}</text>

            {/* Zone 3: Internet / Public */}
            <rect x="714" y="24" width="250" height="114" rx="16" className={matrix?.public_acme_enabled !== false ? "fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/60" : "fill-slate-200/50 dark:fill-slate-900/50 stroke-slate-400/50"} strokeWidth="1.5" strokeDasharray={matrix?.public_acme_enabled !== false ? "" : "5 4"} />
            <text x="730" y="50" className="fill-emerald-900 dark:fill-emerald-200 text-[13px] font-bold">
              {t("firewall.internetOutboundOnly443")} {matrix?.public_acme_enabled === false ? `(${t("common.off").toUpperCase()})` : ""}
            </text>
            <text x="730" y="72" className="fill-slate-700 dark:fill-slate-300 text-[11px]">{t("firewall.publicAcmeCasLet")}</text>
            <text x="730" y="90" className="fill-slate-700 dark:fill-slate-300 text-[11px]">• DNS-01 APIs (Cloudflare, Infomaniak, …)</text>
            <text x="730" y="108" className="fill-slate-700 dark:fill-slate-300 text-[11px]">• Entra ID / Teams / M365 Graph</text>

            {/* Zone 4: Internal targets & site relay */}
            <rect x="714" y="156" width="250" height="120" rx="16" className="fill-purple-50/70 dark:fill-purple-950/20 stroke-purple-500/60" strokeWidth="1.5" />
            <text x="730" y="182" className="fill-purple-900 dark:fill-purple-200 text-[13px] font-bold">{t("firewall.targetsMonitoring")}</text>
            {outboundPreview.length === 0 ? (
              <text x="730" y="208" className="fill-slate-600 dark:fill-slate-400 text-[11px]">
                {t("firewall.targetSystemsConfiguredYet")}
              </text>
            ) : (
              outboundPreview.map((r, i) => (
                <text key={r.id} x="730" y={204 + i * 17} className="fill-slate-700 dark:fill-slate-300 text-[10px] font-mono">
                  • {r.destination.slice(0, 22)} ({r.port_proto.split(" ")[0]})
                </text>
              ))
            )}

            {/* Connection arrows */}
            <line x1="246" y1="90" x2="342" y2="112" stroke="#0284c7" strokeWidth="2" markerEnd="url(#arrowBlue)" />
            <line x1="246" y1="144" x2="342" y2="124" stroke="#0284c7" strokeWidth="2" markerEnd="url(#arrowBlue)" />
            <line x1="246" y1="198" x2="342" y2="160" stroke="#0284c7" strokeWidth="1.8" markerEnd="url(#arrowBlue)" />

            <line x1="614" y1="114" x2="710" y2="82" stroke="#059669" strokeWidth="2" markerEnd="url(#arrowGreen)" />
            <text x="632" y="88" className="fill-emerald-700 dark:fill-emerald-300 text-[10px] font-mono">{t("firewall.diagramOut443")}</text>

            <line x1="614" y1="168" x2="710" y2="206" stroke="#9333ea" strokeWidth="2" markerEnd="url(#arrowPurple)" />
            <text x="626" y="176" className="fill-purple-700 dark:fill-purple-300 text-[10px] font-mono">Push / Probe</text>
          </svg>
        </div>
      </div>

      {/* Filterable firewall rule table */}
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-base font-bold">{t("firewall.requiredFirewallRules")} ({rules.length})</h3>
          <div className="flex gap-1.5">
            {(
              [
                ["all", t("firewall.all")],
                ["inbound", t("firewall.inboundServer")],
                ["outbound", t("firewall.outboundServer")],
                ["site_relay", t("firewall.siteRelayLan2")],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                onClick={() => setFilterDir(k)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold cursor-pointer ${
                  filterDir === k
                    ? "bg-sky-600 text-white"
                    : "bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="text-left text-slate-500 border-b border-slate-200 dark:border-slate-800">
                <th className="py-2 pr-3">{t("firewall.direction")}</th>
                <th className="py-2 pr-3">{t("firewall.source")}</th>
                <th className="py-2 pr-3">{t("firewall.destination")}</th>
                <th className="py-2 pr-3">{t("firewall.portProtocol")}</th>
                <th className="py-2 pr-3">{t("firewall.categoryPurpose")}</th>
                <th className="py-2">{t("common.status")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="py-3 pr-3 font-semibold whitespace-nowrap">
                    {r.direction === "inbound" ? (
                      <span className="inline-flex items-center gap-1 text-sky-700 dark:text-sky-300">
                        <ArrowDownLeft className="w-3.5 h-3.5" /> {t("firewall.inbound")}
                      </span>
                    ) : r.direction === "outbound" ? (
                      <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-300">
                        <ArrowUpRight className="w-3.5 h-3.5" /> {t("firewall.outbound")}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-purple-700 dark:text-purple-300">
                        <ArrowUpRight className="w-3.5 h-3.5" /> Site-Relay
                      </span>
                    )}
                  </td>
                  <td className="py-3 pr-3 font-mono">{r.source}</td>
                  <td className="py-3 pr-3 font-mono font-semibold">{r.destination}</td>
                  <td className="py-3 pr-3 font-mono text-sky-700 dark:text-sky-300">{r.port_proto}</td>
                  <td className="py-3 pr-3">
                    <div className="font-semibold">{r.category}</div>
                    <div className="text-slate-500 dark:text-slate-400">{r.purpose}</div>
                  </td>
                  <td className="py-3">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${
                        r.status === "active"
                          ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                          : r.status === "restart_pending"
                            ? "bg-amber-500/15 text-amber-800 dark:text-amber-200"
                            : "bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400"
                      }`}
                    >
                      {r.status === "active" ? t("firewall.required") : r.status === "restart_pending" ? t("firewall.restartPending") : t("firewall.moduleOff")}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
