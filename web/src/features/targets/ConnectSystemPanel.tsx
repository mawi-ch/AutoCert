import { useEffect, useState, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Bot, Check, CircleAlert, Network, Play, Server, ShieldCheck } from "lucide-react";
import { apiRequest, type CertItem, type TargetFieldSpec, type TargetItem, type TargetTemplate } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { plainInputProps, secretInputProps } from "../../lib/noAutofill";
import { Button } from "../../components/ui/Button";
import { SidePanel } from "../../components/ui/SidePanel";
import { Hint, StepBar, fieldInput, fieldLabel } from "../../components/ui/Steps";
import { ModuleCatalogHint } from "../modules/ModuleCatalogHint";
import { CATEGORY_ORDER, useModuleLabels } from "../modules/labels";
import { AgentInstallSteps, registerAgent, type AgentOnboarding } from "./AgentInstallSteps";
import { ErrorText } from "../../components/ErrorText";
import { IISSitePicker } from "./IISSitePicker";
import { useTargetsCtx } from "./TargetsContext";

type Mode = TargetTemplate["default_mode"];
type Values = Record<string, string | number | boolean>;

// Manual section per connection path: the agent overview, or the connectors for direct push.
const HELP_CHAPTER = "05-target-connectors-and-agent.md";
const helpTarget = (mode: string) => `${HELP_CHAPTER}#${mode === "direct" ? "connectors" : "agent"}`;
const input = fieldInput;
const label = fieldLabel;

/** Required fields without a value; checkboxes always have one. */
const missing = (fields: TargetFieldSpec[], values: Values | Record<string, string>) =>
  fields.some((f) => f.required && f.input_type !== "checkbox" && String(values[f.key] ?? "").trim() === "");

/** Certificates a system can use: not revoked and not a pure client certificate (agent mTLS, 802.1X). */
export const deployable = (c: CertItem) => c.status !== "revoked" && c.profile !== "tls_client";

/** Modes a template offers: its default, plus the site relay where the connector supports it. */
export const modesOf = (tpl?: TargetTemplate): Mode[] =>
  !tpl ? [] : tpl.supports_site_relay && tpl.default_mode !== "site_relay" ? [tpl.default_mode, "site_relay"] : [tpl.default_mode];

/**
 * Guided way to connect a system: what → connection → settings → certificate → save and test.
 * One hint per step; the path diagram on top shows where the step sits between AutoCert and the system.
 * With `edit` the same steps change an existing system: the type stays, the certificate step is left out
 * (assigning needs another permission) and empty credential fields keep the stored values.
 */
export function ConnectSystemPanel({ initialCertId, edit, onClose }: { initialCertId?: string; edit?: TargetItem; onClose: () => void }) {
  const { t } = useI18n();
  const { navigate, setHelpOpen } = useApp();
  const {
    certs,
    cas,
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
    loadViewData,
    onRefresh,
    onFirewallChange,
    pushToast,
  } = useTargetsCtx();
  const moduleLabels = useModuleLabels();
  const [step, setStep] = useState(0);
  const [name, setName] = useState(edit?.name ?? "");
  const [agentId, setAgentId] = useState(edit?.agent_id ?? "");
  const [certId, setCertId] = useState(edit?.assigned_cert_id ?? initialCertId ?? "");
  const [busy, setBusy] = useState(false);
  const [newAgent, setNewAgent] = useState<{ name: string; host: string; os: string; caId: string } | null>(null);
  const [onboarding, setOnboarding] = useState<AgentOnboarding | null>(null);
  const [savedId, setSavedId] = useState("");
  const [test, setTest] = useState<{ ok: boolean; text: string } | null>(null);

  // Editing starts from the stored settings of the system.
  const editTpl = edit && templates.find((x) => x.type === edit.connector_type);
  useEffect(() => {
    if (!edit || !editTpl) return;
    applyTemplateDefaults(editTpl);
    setCategory(editTpl.category);
    setExecMode(edit.execution_mode as Mode);
    setCfgValues((v) => ({ ...v, ...edit.config_json }));
  }, [edit?.id, !!editTpl]); // eslint-disable-line react-hooks/exhaustive-deps

  const tpl = templates.find((x) => x.type === selectedType);
  const [category, setCategory] = useState<TargetTemplate["category"]>(tpl?.category ?? "appliance");
  const inCategory = templates
    .filter((x) => x.category === category)
    .sort((a, b) => rank(a.group) - rank(b.group));
  const groups: [string, TargetTemplate[]][] = [];
  for (const x of inCategory) {
    const last = groups[groups.length - 1];
    if (last && last[0] === (x.group ?? "")) last[1].push(x);
    else groups.push([x.group ?? "", [x]]);
  }
  const modes = modesOf(tpl);
  const usesAgent = execMode !== "direct";
  const fittingAgents = agents.filter((a) =>
    execMode === "site_relay" ? a.is_site_relay : a.os_arch.startsWith(tpl?.type === "agent_linux" ? "linux" : "windows"),
  );
  const agent = agents.find((a) => a.id === agentId);
  const issuingCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");
  const activeCerts = certs.filter(deployable);

  // A freshly registered agent reports in after installation: refresh until it is online.
  const waiting = step === 1 && !!agent && agent.status !== "online";
  useEffect(() => {
    if (!waiting) return;
    const id = window.setInterval(() => void loadViewData(), 5000);
    return () => window.clearInterval(id);
  }, [waiting]); // eslint-disable-line react-hooks/exhaustive-deps

  function pickCategory(cat: TargetTemplate["category"]) {
    setCategory(cat);
    const first = templates.filter((x) => x.category === cat).sort((a, b) => rank(a.group) - rank(b.group))[0];
    if (first) applyTemplateDefaults(first);
    setAgentId("");
  }

  const allSteps = [t("targets.connectStepWhat"), t("targets.connectStepLink"), t("targets.connectStepWhere"), t("targets.connectStepCert"), t("targets.connectStepTest")];
  const order = edit ? [0, 1, 2, 4] : [0, 1, 2, 3, 4];
  const pos = order.indexOf(step);
  const steps = order.map((i) => allSteps[i]);
  const valid = [
    !!tpl && name.trim() !== "",
    (!usesAgent || !!agentId) && (!!edit || !missing(tpl?.credential_fields ?? [], credValues)),
    !missing(tpl?.config_fields ?? [], cfgValues),
    true,
    true,
  ];

  async function handleRegisterAgent() {
    if (!newAgent) return;
    setBusy(true);
    try {
      const res = await registerAgent({
        name: newAgent.name,
        hostname: newAgent.host,
        os_arch: newAgent.os,
        is_site_relay: execMode === "site_relay",
        issuing_ca_id: newAgent.caId || (issuingCAs.length === 1 ? issuingCAs[0].id : ""),
      });
      setOnboarding(res);
      setNewAgent(null);
      setAgentId(res.agent.id);
      onFirewallChange?.(t("targets.firewallHintAgent", { name: res.agent.name }));
      await loadViewData();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSave() {
    if (!tpl) return;
    setBusy(true);
    try {
      const res = await apiRequest<{ id: string }>(edit ? `/api/v1/targets/${edit.id}` : "/api/v1/targets", {
        method: edit ? "PUT" : "POST",
        body: {
          name,
          connector_type: tpl.type,
          execution_mode: execMode,
          agent_id: usesAgent ? agentId : "",
          assigned_cert_id: certId,
          config: cfgValues,
          credentials: credValues,
        },
      });
      setSavedId(res.id);
      setCredValues({});
      pushToast("ok", t("targets.targetSavedSecurely", { targetName: name }));
      if (!edit) onFirewallChange?.(t("targets.firewallHintTarget", { name }));
      await onRefresh();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTest() {
    setBusy(true);
    setTest(null);
    try {
      const res = await apiRequest<{ message: string }>(`/api/v1/targets/${savedId}/deploy`, { method: "POST" });
      setTest({ ok: true, text: res.message || t("targets.deploymentTriggered") });
    } catch (err) {
      setTest({ ok: false, text: (err as Error).message });
    } finally {
      setBusy(false);
      await onRefresh();
    }
  }

  const footer = savedId ? (
    <>
      <span />
      <Button variant="primary" onClick={onClose}>
        <Check className="w-4 h-4" aria-hidden="true" /> {t("targets.connectDone")}
      </Button>
    </>
  ) : (
    <>
      <Button variant="ghost" onClick={() => (pos === 0 ? onClose() : setStep(order[pos - 1]))}>
        <ArrowLeft className="w-4 h-4" aria-hidden="true" /> {pos === 0 ? t("confirm.cancel") : t("wizard.back")}
      </Button>
      {pos < steps.length - 1 ? (
        <Button variant="primary" disabled={!valid[step]} onClick={() => setStep(order[pos + 1])}>
          {t("wizard.next")} <ArrowRight className="w-4 h-4" aria-hidden="true" />
        </Button>
      ) : (
        <Button variant="primary" disabled={busy || !valid.every(Boolean)} onClick={handleSave}>
          {t("targets.saveTarget")}
        </Button>
      )}
    </>
  );

  return (
    <SidePanel title={edit ? t("targets.editTitle", { name: edit.name }) : t("targets.connectTitle")} onClose={onClose} footer={footer}>
      <div className="space-y-6">
        <StepBar steps={steps} step={pos} onStep={(i) => setStep(order[i])} locked={!!savedId} />

        <ConnectionPath mode={execMode} system={name || t("targets.connectSystem")} agent={agent?.name} focus={step} />

        {step === 0 && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("targets.connectWhatQ")}</h3>
            <div className={edit ? "hidden" : "grid grid-cols-1 sm:grid-cols-3 gap-2"}>
              {(
                [
                  ["appliance", t("targets.firewallsHypervisors"), <Network key="a" />],
                  ["webserver_cloud", t("targets.webCloud"), <Server key="w" />],
                  ["agent_local", "Windows/Linux", <Bot key="l" />],
                ] as const
              ).map(([cat, text, icon]) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => pickCategory(cat)}
                  aria-pressed={category === cat}
                  className={`flex items-center gap-2.5 h-12 px-3 rounded-lg border text-sm font-medium text-left cursor-pointer transition-colors [&>svg]:w-4 [&>svg]:h-4 [&>svg]:shrink-0 ${
                    category === cat
                      ? "border-accent-ink bg-accent-soft text-ink"
                      : "border-line-strong text-ink-muted hover:text-ink hover:bg-raised"
                  }`}
                >
                  {icon}
                  {text}
                </button>
              ))}
            </div>
            <div>
              <label htmlFor="cs-tpl" className={label}>
                {t("targets.systemTemplate")}
              </label>
              <select
                id="cs-tpl"
                value={edit ? edit.connector_type : tpl?.category === category ? tpl.type : ""}
                disabled={!!edit}
                onChange={(e) => {
                  const found = templates.find((x) => x.type === e.target.value);
                  if (found) applyTemplateDefaults(found);
                  setAgentId("");
                }}
                className={input}
              >
                {groups.map(([group, list]) =>
                  group ? (
                    <optgroup key={group} label={moduleLabels.category(group)}>
                      {list.map((x) => (
                        <option key={x.type} value={x.type}>
                          {x.name}
                        </option>
                      ))}
                    </optgroup>
                  ) : (
                    list.map((x) => (
                      <option key={x.type} value={x.type}>
                        {x.name}
                      </option>
                    ))
                  ),
                )}
              </select>
              {edit ? (
                <p className="mt-1.5 text-sm text-ink-muted">{t("targets.editTypeFixed")}</p>
              ) : inCategory.length === 0 ? (
                <p className="mt-1.5 text-xs text-warn-ink">{t("system.modNoTemplates")}</p>
              ) : (
                tpl?.category === category && <p className="mt-1.5 text-sm text-ink-muted">{tpl.description}</p>
              )}
            </div>
            <div>
              <label htmlFor="cs-name" className={label}>
                {t("common.name2")}
              </label>
              <input id="cs-name" value={name} onChange={(e) => setName(e.target.value)} placeholder={t("targets.eGFw01Pve01")} className={input} />
            </div>
            <ModuleCatalogHint />
          </section>
        )}

        {step === 1 && tpl && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("targets.connectHowQ")}</h3>
            {modes.length > 1 && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2" role="radiogroup" aria-label={t("targets.connectionPath")}>
                {modes.map((m) => (
                  <button
                    key={m}
                    type="button"
                    role="radio"
                    aria-checked={execMode === m}
                    onClick={() => {
                      setExecMode(m);
                      setAgentId("");
                    }}
                    className={`p-3 rounded-lg border text-left cursor-pointer transition-colors ${
                      execMode === m ? "border-accent-ink bg-accent-soft" : "border-line-strong hover:bg-raised"
                    }`}
                  >
                    <span className="block text-sm font-semibold">{t(MODE_LABEL[m])}</span>
                  </button>
                ))}
              </div>
            )}
            <Hint onMore={() => setHelpOpen(helpTarget(execMode))}>{t(MODE_HINT[execMode])}</Hint>

            {usesAgent && (
              <div className="space-y-3">
                {fittingAgents.length > 0 && (
                  <div>
                    <label htmlFor="cs-agent" className={label}>
                      {t("targets.executingAgent")}
                    </label>
                    <select id="cs-agent" value={agentId} onChange={(e) => setAgentId(e.target.value)} className={input}>
                      <option value="">{t("targets.selectRegisteredAgent")}</option>
                      {fittingAgents.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name} ({a.hostname || a.os_arch})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
                {agent && (
                  <p className={`flex items-center gap-2 text-sm ${agent.status === "online" ? "text-ok-ink" : "text-ink-muted"}`} role="status">
                    <span className={`w-2 h-2 rounded-full ${agent.status === "online" ? "bg-ok" : "bg-warn motion-safe:animate-pulse"}`} aria-hidden="true" />
                    {agent.status === "online" ? t("targets.connectAgentOnline", { name: agent.name }) : t("targets.connectAgentWaiting", { name: agent.name })}
                  </p>
                )}
                {onboarding && agent?.id === onboarding.agent.id && agent.status !== "online" && (
                  <AgentInstallSteps result={onboarding} onError={(m) => pushToast("err", m)} />
                )}
                {!newAgent ? (
                  <Button
                    size="sm"
                    onClick={() =>
                      setNewAgent({
                        name: "",
                        host: "",
                        os: execMode === "site_relay" || tpl.type === "agent_linux" ? "linux/amd64" : "windows/amd64",
                        caId: "",
                      })
                    }
                  >
                    <Bot className="w-3.5 h-3.5" aria-hidden="true" /> {t("targets.connectAgentNew")}
                  </Button>
                ) : issuingCAs.length === 0 ? (
                  <div className="p-3 rounded-lg border border-warn/40 bg-warn/10 text-sm space-y-2">
                    <p>{t("targets.noIssuingCa")}</p>
                    <Button
                      size="sm"
                      onClick={() => {
                        onClose();
                        navigate("pki", "sub");
                      }}
                    >
                      {t("targets.noIssuingCaAction")}
                    </Button>
                  </div>
                ) : (
                  <div className="p-4 rounded-lg border border-line space-y-3">
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                      <div>
                        <label htmlFor="cs-an" className={label}>
                          {t("common.name2")}
                        </label>
                        <input id="cs-an" value={newAgent.name} onChange={(e) => setNewAgent({ ...newAgent, name: e.target.value })} placeholder={t("targets.agentNameEG")} className={input} />
                      </div>
                      <div>
                        <label htmlFor="cs-ah" className={label}>
                          {t("targets.connectAgentHost")}
                        </label>
                        <input id="cs-ah" value={newAgent.host} onChange={(e) => setNewAgent({ ...newAgent, host: e.target.value })} className={input} {...plainInputProps} />
                      </div>
                      <div>
                        <label htmlFor="cs-ao" className={label}>
                          {t("targets.connectAgentOs")}
                        </label>
                        <select id="cs-ao" value={newAgent.os} onChange={(e) => setNewAgent({ ...newAgent, os: e.target.value })} className={input}>
                          <option value="windows/amd64">Windows Server (amd64)</option>
                          <option value="linux/amd64">Linux (amd64)</option>
                          <option value="linux/arm64">Linux (arm64)</option>
                        </select>
                      </div>
                      {issuingCAs.length > 1 && (
                        <div>
                          <label htmlFor="cs-ac" className={label}>
                            {t("targets.mtlsClientCertificateIssuing")}
                          </label>
                          <select id="cs-ac" value={newAgent.caId} onChange={(e) => setNewAgent({ ...newAgent, caId: e.target.value })} className={input}>
                            <option value="">{t("targets.selectCaAgentCertificate")}</option>
                            {issuingCAs.map((c) => (
                              <option key={c.id} value={c.id}>
                                {c.common_name}
                              </option>
                            ))}
                          </select>
                        </div>
                      )}
                    </div>
                    <div className="flex gap-2">
                      <Button
                        variant="primary"
                        size="sm"
                        disabled={busy || !newAgent.name.trim() || (issuingCAs.length > 1 && !newAgent.caId)}
                        onClick={handleRegisterAgent}
                      >
                        {t("app.newAgent")}
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => setNewAgent(null)}>
                        {t("confirm.cancel")}
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {tpl.credential_fields.length > 0 && (
              <div className="space-y-3 pt-2">
                <h4 className="text-sm font-semibold flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-ink-faint" aria-hidden="true" /> {t("targets.connectCredsTitle")}
                </h4>
                <p className="text-sm text-ink-muted">{t(edit ? "targets.editCredsHint" : "targets.connectCredsHint")}</p>
                {tpl.credential_fields.map((f) => (
                  <Field key={f.key} f={f} value={credValues[f.key] ?? ""} onChange={(v) => setCredValues({ ...credValues, [f.key]: String(v) })} secret />
                ))}
              </div>
            )}
          </section>
        )}

        {step === 2 && tpl && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("targets.connectWhereQ")}</h3>
            {tpl.type === "agent_windows_iis" && agentId && (
              <IISSitePicker agentId={agentId} onPick={(c) => setCfgValues({ ...cfgValues, ...c })} />
            )}
            {tpl.config_fields.map((f) => (
              <Field key={f.key} f={f} value={cfgValues[f.key] ?? ""} onChange={(v) => setCfgValues({ ...cfgValues, [f.key]: v })} />
            ))}
            {tpl.config_fields.length === 0 && <p className="text-sm text-ink-muted">{t("targets.connectNothingToSet")}</p>}
          </section>
        )}

        {step === 3 && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("targets.connectCertQ")}</h3>
            <div>
              <label htmlFor="cs-cert" className={label}>
                {t("targets.connectStepCert")}
              </label>
              <select id="cs-cert" value={certId} onChange={(e) => setCertId(e.target.value)} className={input}>
                <option value="">{t("targets.assignLaterTarget")}</option>
                {activeCerts.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.common_name})
                  </option>
                ))}
              </select>
            </div>
            <Hint>{t(certId ? "targets.connectCertHint" : "targets.connectCertMissing")}</Hint>
          </section>
        )}

        {step === 4 && tpl && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{savedId ? t("targets.connectSavedTitle") : t("targets.connectSummary")}</h3>
            <dl className="grid grid-cols-[minmax(0,10rem)_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
              <Row k={t("targets.connectSumName")} v={name} />
              <Row k={t("targets.connectSumTemplate")} v={tpl.name} />
              <Row k={t("targets.connectSumPath")} v={t(MODE_LABEL[execMode]) + (agent ? ` · ${agent.name}` : "")} />
              <Row k={t("targets.connectStepCert")} v={activeCerts.find((c) => c.id === certId)?.name ?? t("targets.assignLaterTarget")} />
            </dl>
            {savedId &&
              (certId ? (
                <div className="space-y-3">
                  <Hint>{t("targets.connectTestHint")}</Hint>
                  <Button variant="primary" disabled={busy} onClick={handleTest}>
                    <Play className="w-4 h-4" aria-hidden="true" /> {t(test ? "targets.connectTestAgain" : "targets.connectTest")}
                  </Button>
                  {test && (
                    <p
                      role="status"
                      className={`flex items-start gap-2 p-3 rounded-lg border text-sm break-words ${
                        test.ok ? "border-ok/40 bg-ok/10" : "border-bad/40 bg-bad/10"
                      }`}
                    >
                      {test.ok ? (
                        <Check className="w-4 h-4 mt-0.5 shrink-0 text-ok-ink" aria-hidden="true" />
                      ) : (
                        <CircleAlert className="w-4 h-4 mt-0.5 shrink-0 text-bad-ink" aria-hidden="true" />
                      )}
                      <span className="min-w-0">{test.ok ? test.text : <ErrorText text={test.text} />}</span>
                    </p>
                  )}
                </div>
              ) : (
                <Hint>{t("targets.connectTestNoCert")}</Hint>
              ))}
          </section>
        )}
      </div>
    </SidePanel>
  );
}

const rank = (g?: string) => (g ? CATEGORY_ORDER.indexOf(g) + 1 || 99 : 0);

export const MODE_LABEL = {
  direct: "targets.connectModeDirect",
  site_relay: "targets.connectModeRelay",
  agent_local: "targets.connectModeAgent",
} as const;
const MODE_HINT = {
  direct: "targets.connectModeDirectHint",
  site_relay: "targets.connectModeRelayHint",
  agent_local: "targets.connectModeAgentHint",
} as const;

function Row({ k, v }: { k: string; v: string }) {
  return (
    <>
      <dt className="text-ink-muted">{k}</dt>
      <dd className="min-w-0 break-words">{v}</dd>
    </>
  );
}

/** One configuration or credential field of a target template. */
function Field({
  f,
  value,
  onChange,
  secret,
}: {
  f: TargetFieldSpec;
  value: string | number | boolean;
  onChange: (v: string | number | boolean) => void;
  secret?: boolean;
}) {
  const id = `cs-f-${f.key}`;
  const hint = f.hint && <p className="mt-1 text-xs text-ink-faint">{f.hint}</p>;
  if (f.input_type === "checkbox")
    return (
      <div>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input type="checkbox" checked={Boolean(value)} onChange={(e) => onChange(e.target.checked)} />
          {f.label}
        </label>
        {hint}
      </div>
    );
  const text = (
    <label htmlFor={id} className={label}>
      {f.label} {f.required ? "*" : ""}
    </label>
  );
  if (f.input_type === "select")
    return (
      <div>
        {text}
        <select id={id} value={String(value)} onChange={(e) => onChange(e.target.value)} className={input}>
          {f.options?.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        {hint}
      </div>
    );
  if (f.input_type === "textarea")
    return (
      <div>
        {text}
        <textarea
          id={id}
          rows={4}
          value={String(value)}
          placeholder={f.placeholder || ""}
          onChange={(e) => onChange(e.target.value)}
          className={`${input} h-auto py-2 font-mono text-xs`}
          {...plainInputProps}
        />
        {hint}
      </div>
    );
  const password = f.input_type === "password";
  return (
    <div>
      {text}
      <input
        id={id}
        type={password ? "password" : f.input_type === "number" ? "number" : "text"}
        value={String(value)}
        placeholder={f.placeholder || ""}
        onChange={(e) => onChange(f.input_type === "number" ? Number(e.target.value) : e.target.value)}
        className={input}
        {...(password && secret ? secretInputProps : plainInputProps)}
      />
      {hint}
    </div>
  );
}

/** AutoCert, the connection and the system as a path; the part the current step is about is highlighted. */
function ConnectionPath({ mode, system, agent, focus }: { mode: Mode; system: string; agent?: string; focus: number }) {
  const { t } = useI18n();
  const node = (icon: ReactNode, title: string, sub: string, on: boolean) => (
    <div
      className={`min-w-0 flex-1 flex items-center gap-2.5 p-2.5 rounded-lg border transition-colors [&>svg]:w-4 [&>svg]:h-4 [&>svg]:shrink-0 ${
        on ? "border-accent-ink bg-accent-soft" : "border-line"
      }`}
    >
      {icon}
      <span className="min-w-0">
        <span className="block text-sm font-semibold truncate">{title}</span>
        <span className="block text-xs text-ink-faint truncate">{sub}</span>
      </span>
    </div>
  );
  const edge = (text: string, inbound: boolean) => (
    <div className="shrink-0 flex flex-col items-center justify-center px-1 text-[11px] text-ink-faint">
      <span aria-hidden="true">{inbound ? "◀───" : "───▶"}</span>
      <span className="whitespace-nowrap">{text}</span>
    </div>
  );
  return (
    <div className="hidden sm:flex items-stretch gap-1 p-3 rounded-xl bg-inset border border-line" aria-label={t("targets.connectPathLabel")} role="img">
      {node(<ShieldCheck />, "AutoCert", t("targets.connectPathServer"), focus === 3 || focus === 4)}
      {mode === "direct" && edge(t("targets.connectPathDirect"), false)}
      {mode === "agent_local" && edge(t("targets.connectPathOutbound"), true)}
      {mode === "site_relay" && (
        <>
          {edge(t("targets.connectPathOutbound"), true)}
          {node(<Bot />, agent ?? t("targets.connectModeRelay"), t("targets.connectPathRelay"), focus === 1 || focus === 4)}
          {edge(t("targets.connectPathLocal"), false)}
        </>
      )}
      {node(
        mode === "agent_local" ? <Bot /> : <Server />,
        system,
        mode === "agent_local" ? (agent ? t("targets.connectPathWithAgent", { name: agent }) : t("targets.connectPathAgentHere")) : t("targets.connectPathTarget"),
        focus === 0 || focus === 2 || focus === 4 || (focus === 1 && mode !== "site_relay"),
      )}
    </div>
  );
}
