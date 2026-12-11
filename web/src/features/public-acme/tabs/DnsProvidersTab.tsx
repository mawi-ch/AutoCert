import React, { useState } from "react";
import { CopyButton } from "../../../components/CopyButton";
import {
  Globe,
  CheckCircle2,
  AlertTriangle,
  Trash2,
  Search,
  Sparkles,
  ArrowRight,
  ShieldCheck,
  Pencil,
} from "lucide-react";
import { apiRequest, type CNAMEDiagnostic } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { usePublicAcmeCtx } from "../PublicAcmeContext";
import { useApp } from "../../../app/AppContext";
import { acmeBaseUrl } from "../../../lib/acmeUrl";
import { DnsProviderTools } from "../DnsProviderTools";
import { plainInputProps, secretInputProps } from "../../../lib/noAutofill";
import { ModuleCatalogHint } from "../../modules/ModuleCatalogHint";

export function DnsProvidersTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { pushToast, busy, setBusy, templates, providers, loadAll } =
    usePublicAcmeCtx();
  const { sys } = useApp();
  // Selected template & dynamic credential form
  const [selectedCode, setSelectedCode] = useState<string>("");
  const [provName, setProvName] = useState<string>("");
  const [aliasDomain, setAliasDomain] = useState<string>("");
  const [allowedDomains, setAllowedDomains] = useState<string>("");
  const [fieldValues, setFieldValues] = useState<Record<string, string>>({});
  // Live CNAME Calculator & Checker
  const [testDomain, setTestDomain] = useState<string>("kunde.ch");
  const [testAlias, setTestAlias] = useState<string>("acme-auth.example.com");
  const [cnameDiag, setCnameDiag] = useState<CNAMEDiagnostic | null>(null);
  const [toolsId, setToolsId] = useState<string | null>(null);
  const [showForm, setShowForm] = useState(false);
  const formOpen = showForm || providers.length === 0;
  const toolsProvider = providers.find((x) => x.id === toolsId);
  const activeTemplate =
    templates.find((t) => t.code === selectedCode) || templates[0];
  function selectTemplate(tpl: (typeof templates)[number]) {
    setSelectedCode(tpl.code);
    const defaults: Record<string, string> = {};
    for (const f of tpl.fields) {
      if (f.default) defaults[f.key] = f.default;
    }
    setFieldValues(defaults);
  }
  const chTemplates = templates.filter(
    (t) => t.region === "CH" || t.region === "DACH",
  );
  const otherTemplates = templates.filter(
    (t) => t.region !== "CH" && t.region !== "DACH",
  );
  const cleanCustDom = testDomain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
  const cleanAliasDom = testAlias.trim().toLowerCase().replace(/\.$/, "");
  const computedTarget = cleanAliasDom
    ? `_acme-challenge.${cleanCustDom}.${cleanAliasDom}`
    : `_acme-challenge.${cleanCustDom}`;
  async function handleSaveProvider(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/dns-providers", {
        method: "POST",
        body: {
          name: provName,
          provider_code: activeTemplate?.code ?? "",
          challenge_alias_domain: aliasDomain,
          allowed_domains: allowedDomains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          propagation_timeout_seconds: 90,
          credentials: fieldValues,
        },
      });
      setProvName("");
      setAllowedDomains("");
      setFieldValues({});
      setShowForm(false);
      pushToast("ok", t("publicAcme.dns01ProviderSaved", { provName }));
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDeleteProvider(id: string) {
    const name = providers.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: t("publicAcme.deleteDnsProvider"),
      message: t("publicAcme.removedPublicCertificatesUsing", { name }),
      confirmLabel: t("common.delete"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/dns-providers/${id}`, { method: "DELETE" });
      pushToast("ok", t("publicAcme.dnsProviderDeleted"));
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleCheckCNAME() {
    setBusy(true);
    try {
      const out = await apiRequest<CNAMEDiagnostic>(
        "/api/v1/dns-providers/check-cname",
        {
          method: "POST",
          body: { domain: testDomain, challenge_alias_domain: testAlias },
        },
      );
      setCnameDiag(out);
      pushToast(out.delegation_ready ? "ok" : "err", out.message);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="space-y-6">
        {/* 1. Visible right at the top: configured DNS-01 providers */}
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
            <h3 className="text-base font-bold">
              {t("publicAcme.configuredDns01Providers")} ({providers.length})
            </h3>
            {providers.length > 0 && (
              <button
                type="button"
                onClick={() => setShowForm((v) => !v)}
                aria-expanded={formOpen}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
              >
                {showForm
                  ? t("confirm.cancel")
                  : `+ ${t("publicAcme.addNewDnsProvider")}`}
              </button>
            )}
          </div>
          {providers.length === 0 ? (
            <p className="text-sm text-slate-500 dark:text-slate-400">
              {t("publicAcme.dns01ProviderConfigured")}
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-slate-400 border-b border-slate-200 dark:border-slate-800">
                    <th className="py-2">{t("common.name")}</th>
                    <th className="py-2">{t("publicAcme.driver")}</th>
                    <th className="py-2">{t("publicAcme.cnameAliasZone")}</th>
                    <th className="py-2">{t("publicAcme.allowedDomainsCol")}</th>
                    <th className="py-2">
                      {t("publicAcme.publicAcmeProxySynology")}
                    </th>
                    <th className="py-2">{t("publicAcme.dbProtection")}</th>
                    <th className="py-2">{t("common.action")}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {providers.map((p) => {
                    const proxyUrl = `${acmeBaseUrl(sys)}/public/${p.id}/directory`;
                    return (
                      <tr key={p.id}>
                        <td className="py-3 font-semibold">{p.name}</td>
                        <td className="py-3 font-mono text-xs text-sky-500 dark:text-sky-400">
                          {p.provider_code}
                        </td>
                        <td className="py-3 font-mono text-xs">
                          {p.challenge_alias_domain || (
                            <span className="text-slate-500">
                              {t("publicAcme.directMode")}
                            </span>
                          )}
                        </td>
                        <td className="py-3 font-mono text-xs">
                          {p.allowed_domains && p.allowed_domains.length > 0 ? (
                            p.allowed_domains.join(", ")
                          ) : (
                            <span className="text-slate-500">{t("publicAcme.allDomainsAllowed")}</span>
                          )}
                        </td>
                        <td className="py-3">
                          <CopyButton
                            text={proxyUrl}
                            label={`/acme/public/…`}
                            className="font-mono text-[11px]"
                          />
                        </td>
                        <td className="py-3 text-xs">{p.storage_mode}</td>
                        <td className="py-3">
                          {can("manage_pki") && (
                            <div className="flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() =>
                                  setToolsId(toolsId === p.id ? null : p.id)
                                }
                                aria-label={t("publicAcme.providerEditTest", {
                                  name: p.name,
                                })}
                                aria-expanded={toolsId === p.id}
                                className="p-1.5 rounded-lg hover:bg-sky-500/20 text-sky-600 dark:text-sky-400 cursor-pointer"
                              >
                                <Pencil
                                  className="w-4 h-4"
                                  aria-hidden="true"
                                />
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDeleteProvider(p.id)}
                                aria-label={t("publicAcme.deleteDnsProvider")}
                                className="p-1.5 rounded-lg hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 cursor-pointer"
                              >
                                <Trash2
                                  className="w-4 h-4"
                                  aria-hidden="true"
                                />
                              </button>
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
          {toolsProvider && (
            <DnsProviderTools
              key={toolsProvider.id}
              provider={toolsProvider}
              onClose={() => setToolsId(null)}
              onSaved={loadAll}
              pushToast={pushToast}
            />
          )}
        </div>

        {formOpen && (
          <div
            id="dns-provider-setup"
            className="grid grid-cols-1 lg:grid-cols-12 gap-6"
          >
            {/* Left: Provider Catalog */}
            <div className="lg:col-span-5 p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-sky-600 dark:text-sky-400 mb-2">
                  {t("publicAcme.europeanRegionalDnsProviders")}
                </div>
                <div className="space-y-1.5">
                  {chTemplates.map((tpl) => (
                    <button
                      type="button"
                      key={tpl.code}
                      onClick={() => selectTemplate(tpl)}
                      className={`w-full text-left px-3.5 py-2.5 rounded-xl border text-xs transition cursor-pointer flex items-center justify-between ${
                        activeTemplate?.code === tpl.code
                          ? "bg-sky-500/15 border-sky-500/40 text-sky-600 dark:text-sky-300 font-semibold"
                          : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      <span>{tpl.name}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          tpl.mode === "native_api"
                            ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                            : "bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200"
                        }`}
                      >
                        {tpl.mode === "native_api"
                          ? t("publicAcme.directApi")
                          : t("publicAcme.cnameDelegation")}
                      </span>
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="text-xs font-bold uppercase tracking-wider text-slate-400 mb-2">
                  {t("publicAcme.globalDns01Apis")}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                  {otherTemplates.map((t) => (
                    <button
                      type="button"
                      key={t.code}
                      onClick={() => selectTemplate(t)}
                      className={`text-left px-3 py-2 rounded-xl border text-xs transition cursor-pointer ${
                        activeTemplate?.code === t.code
                          ? "bg-sky-500/15 border-sky-500/40 text-sky-600 dark:text-sky-300 font-semibold"
                          : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      {t.name}
                    </button>
                  ))}
                </div>
              </div>
              <ModuleCatalogHint />
            </div>

            {/* Right: Dynamic Template Form OR Swiss CNAME Guide */}
            <div className="lg:col-span-7 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5">
              {activeTemplate && (
                <>
                  <div>
                    <div className="flex items-center gap-2">
                      <h3 className="text-lg font-bold">
                        {activeTemplate.name}
                      </h3>
                      <span className="px-2 py-0.5 text-[11px] rounded-full bg-sky-500/15 text-sky-400 font-semibold">
                        {activeTemplate.module
                          ? t("system.modBadge")
                          : activeTemplate.mode === "native_api"
                            ? "Native Go DNS-01 API"
                            : t("publicAcme.cnameDelegationWizard")}
                      </span>
                    </div>
                    <p className="text-xs text-slate-400 mt-1">
                      {activeTemplate.summary}
                    </p>
                  </div>

                  {activeTemplate.panel_steps &&
                    activeTemplate.panel_steps.length > 0 && (
                      <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-2">
                        <div className="text-xs font-semibold text-sky-400 flex items-center gap-1.5">
                          <Sparkles className="w-3.5 h-3.5" />{" "}
                          {t("publicAcme.guideFor")} {activeTemplate.name}:
                        </div>
                        <ol className="list-decimal list-inside text-xs text-slate-600 dark:text-slate-300 space-y-1.5">
                          {activeTemplate.panel_steps.map((step, idx) => (
                            <li key={idx}>{step}</li>
                          ))}
                        </ol>
                      </div>
                    )}

                  {activeTemplate.mode === "native_api" ? (
                    <form
                      onSubmit={handleSaveProvider}
                      autoComplete="off"
                      className="space-y-3.5"
                    >
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
                        <div className="min-w-0">
                          <label className="block text-xs font-medium mb-1">
                            {t("publicAcme.displayNameAutocert")}
                          </label>
                          <input
                            value={provName}
                            onChange={(e) => setProvName(e.target.value)}
                            required
                            {...plainInputProps}
                            placeholder={`${t("publicAcme.eG")} ${activeTemplate.name} Prod`}
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                          />
                        </div>
                        <div className="min-w-0">
                          <label className="block text-xs font-medium mb-1">
                            {t("publicAcme.isolatedCnameChallengeZone")}{" "}
                            <span className="text-slate-500">
                              {t("publicAcme.optional")}
                            </span>
                          </label>
                          <input
                            value={aliasDomain}
                            onChange={(e) => setAliasDomain(e.target.value)}
                            {...plainInputProps}
                            placeholder="acme-auth.example.com"
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                          />
                        </div>
                      </div>
                      <div>
                        <label className="block text-xs font-medium mb-1">
                          {t("publicAcme.allowedDomainsLabel")}{" "}
                          <span className="text-slate-500">{t("publicAcme.optional")}</span>
                        </label>
                        <input
                          value={allowedDomains}
                          onChange={(e) => setAllowedDomains(e.target.value)}
                          {...plainInputProps}
                          placeholder="*.firma.ch, example.org"
                          className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                        />
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                          {t("publicAcme.allowedDomainsHint")}
                        </p>
                      </div>

                      {activeTemplate.fields.map((f) => (
                        <div key={f.key}>
                          <label className="block text-xs font-medium mb-1">
                            {f.label} {f.required && "*"}
                          </label>
                          <input
                            type={f.secret ? "password" : f.type || "text"}
                            {...(f.secret ? secretInputProps : plainInputProps)}
                            value={fieldValues[f.key] ?? f.default ?? ""}
                            onChange={(e) =>
                              setFieldValues((prev) => ({
                                ...prev,
                                [f.key]: e.target.value,
                              }))
                            }
                            required={f.required}
                            placeholder={f.placeholder}
                            className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                          />
                          {f.hint && (
                            <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{f.hint}</p>
                          )}
                        </div>
                      ))}

                      <button
                        type="submit"
                        disabled={busy}
                        className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
                      >
                        {t("publicAcme.saveDns01Provider")}
                      </button>
                    </form>
                  ) : (
                    <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 text-xs text-slate-900 dark:text-slate-100 space-y-2 leading-relaxed">
                      <strong className="block text-amber-900 dark:text-amber-300 text-sm">
                        {t("publicAcme.howSecureCnameDelegation", {
                          name: activeTemplate.name,
                        })}
                      </strong>
                      <p>{t("publicAcme.n1ConfigureApiCapable")}</p>
                      <p>
                        {t("publicAcme.n2CalculateVerifyExact", {
                          name: activeTemplate.name,
                        })}
                      </p>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )}

        {/* CNAME calculator – collapsed, only needed for delegation */}
        <details className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <summary className="cursor-pointer">
            <h3 className="text-base font-bold inline-flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />{" "}
              {t("publicAcme.interactiveCnameDelegationCalculator")}
            </h3>
            <p className="text-xs text-slate-400">
              {t("publicAcme.calculatesExactDnsRecord")}
            </p>
          </summary>
          <div className="flex justify-end">
            <button
              onClick={handleCheckCNAME}
              disabled={busy}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
            >
              <Search className="w-3.5 h-3.5" />{" "}
              {t("publicAcme.checkDnsCnameLive")}
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("publicAcme.targetDomainEG")}
              </label>
              <input
                value={testDomain}
                onChange={(e) => setTestDomain(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("publicAcme.apiDrivenChallengeZone")}
              </label>
              <input
                value={testAlias}
                onChange={(e) => setTestAlias(e.target.value)}
                placeholder="acme-auth.example.com"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950 border border-slate-800 flex items-center justify-between gap-4 text-xs font-mono text-sky-300">
            <div className="overflow-x-auto">
              _acme-challenge.{cleanCustDom}. &nbsp; IN &nbsp; CNAME &nbsp;{" "}
              <ArrowRight className="inline w-3.5 h-3.5 text-slate-500 mx-1" />{" "}
              &nbsp; {computedTarget}.
            </div>
            <CopyButton
              text={`_acme-challenge.${cleanCustDom}. 600 IN CNAME ${computedTarget}.`}
            />
          </div>

          {cnameDiag && (
            <div
              className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
                cnameDiag.delegation_ready
                  ? "bg-emerald-50 dark:bg-emerald-950/70 border-emerald-400 dark:border-emerald-500/40 text-emerald-950 dark:text-emerald-100"
                  : "bg-amber-50 dark:bg-slate-800/90 border-amber-400/70 dark:border-amber-500/50 text-slate-900 dark:text-slate-100"
              }`}
            >
              {cnameDiag.delegation_ready ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
              )}
              <div>
                <div className="font-semibold">{cnameDiag.message}</div>
                {cnameDiag.observed_cname && (
                  <div className="mt-1 font-mono opacity-90">
                    {t("publicAcme.currentlyObservedDns")}{" "}
                    {cnameDiag.observed_cname}
                  </div>
                )}
              </div>
            </div>
          )}
        </details>

        {/* Graphic explanation: direct API vs. CNAME delegation – collapsed, it is reference material */}
        <details className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer">
            <h3 className="text-sm font-bold inline-flex items-center gap-2">
              <Globe className="w-4 h-4 text-sky-500" />
              {t("publicAcme.howDoesDns01")}
            </h3>
            <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              {t("publicAcme.inboundPort80443")}
            </span>
          </summary>
          <div className="overflow-x-auto">
            <svg
              viewBox="0 0 920 155"
              className="w-full min-w-[680px] h-auto select-none"
            >
              <defs>
                <marker
                  id="dnsArr"
                  markerWidth="7"
                  markerHeight="7"
                  refX="6"
                  refY="3.5"
                  orient="auto"
                >
                  <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
                </marker>
                <marker
                  id="dnsArrG"
                  markerWidth="7"
                  markerHeight="7"
                  refX="6"
                  refY="3.5"
                  orient="auto"
                >
                  <path d="M0,0 L7,3.5 L0,7 Z" fill="#059669" />
                </marker>
              </defs>
              <rect
                x="12"
                y="20"
                width="205"
                height="112"
                rx="12"
                className="fill-sky-50 dark:fill-sky-950/40 stroke-sky-500"
                strokeWidth="1.6"
              />
              <text
                x="26"
                y="45"
                className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold"
              >
                AutoCert Server
              </text>
              <text
                x="26"
                y="65"
                className="fill-slate-600 dark:fill-slate-400 text-[10px]"
              >
                {t("publicAcme.outbound443Https")}
              </text>
              <text
                x="26"
                y="84"
                className="fill-slate-700 dark:fill-slate-300 text-[10px]"
              >
                1. {t("publicAcme.setTxtChallengeVia")}
              </text>
              <text
                x="26"
                y="101"
                className="fill-slate-700 dark:fill-slate-300 text-[10px]"
              >
                2. {t("publicAcme.acmeCaVerifiesTxt")}
              </text>
              <text
                x="26"
                y="118"
                className="fill-slate-700 dark:fill-slate-300 text-[10px]"
              >
                3. {t("publicAcme.receiveWildcardCertificate")}
              </text>

              <rect
                x="295"
                y="12"
                width="305"
                height="58"
                rx="10"
                className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70"
              />
              <text
                x="310"
                y="33"
                className="fill-emerald-800 dark:fill-emerald-300 text-[11px] font-bold"
              >
                {t("publicAcme.pathDirectApiCloudflare")}
              </text>
              <text
                x="310"
                y="51"
                className="fill-slate-600 dark:fill-slate-400 text-[10px] font-mono"
              >
                _acme-challenge.app.example.org → TXT
              </text>

              <rect
                x="295"
                y="82"
                width="305"
                height="60"
                rx="10"
                className="fill-amber-50/70 dark:fill-amber-950/20 stroke-amber-500/70"
              />
              <text
                x="310"
                y="102"
                className="fill-amber-800 dark:fill-amber-300 text-[11px] font-bold"
              >
                {t("publicAcme.pathBCnameDelegation")}
              </text>
              <text
                x="310"
                y="119"
                className="fill-slate-700 dark:fill-slate-300 text-[10px] font-mono"
              >
                _acme-challenge.app.example.org (CNAME)
              </text>
              <text
                x="310"
                y="133"
                className="fill-slate-500 dark:fill-slate-400 text-[10px] font-mono"
              >
                {t("publicAcme.acmeExampleComAutocert")}
              </text>

              <rect
                x="680"
                y="20"
                width="225"
                height="112"
                rx="12"
                className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700"
              />
              <text
                x="696"
                y="45"
                className="fill-slate-800 dark:fill-slate-100 text-[12px] font-bold"
              >
                Let&apos;s Encrypt / ZeroSSL
              </text>
              <text
                x="696"
                y="66"
                className="fill-slate-600 dark:fill-slate-400 text-[10px]"
              >
                {t("publicAcme.queriesPublicDns")}
              </text>
              <text
                x="696"
                y="82"
                className="fill-slate-600 dark:fill-slate-400 text-[10px]"
              >
                {t("publicAcme.followsCnameAutomatically")}
              </text>
              <text
                x="696"
                y="106"
                className="fill-emerald-700 dark:fill-emerald-400 text-[10px] font-semibold"
              >
                ✓ {t("publicAcme.worksInternalOnlyServers")}
              </text>

              <line
                x1="217"
                y1="54"
                x2="291"
                y2="41"
                stroke="#059669"
                strokeWidth="1.8"
                markerEnd="url(#dnsArrG)"
              />
              <line
                x1="217"
                y1="95"
                x2="291"
                y2="110"
                stroke="#0284c7"
                strokeWidth="1.8"
                markerEnd="url(#dnsArr)"
              />
              <line
                x1="600"
                y1="41"
                x2="676"
                y2="58"
                stroke="#059669"
                strokeWidth="1.8"
                markerEnd="url(#dnsArrG)"
              />
              <line
                x1="600"
                y1="112"
                x2="676"
                y2="90"
                stroke="#0284c7"
                strokeWidth="1.8"
                markerEnd="url(#dnsArr)"
              />
            </svg>
          </div>
        </details>
      </div>
    </>
  );
}
