import { useEffect, useState } from "react";
import { AgentItem, CAItem, CertItem, TargetItem, TargetTemplate, apiRequest, asArray, isAbortError } from "../../api";

export interface Props {
  tenantId: string;
  certs: CertItem[];
  cas: CAItem[];
  targets: TargetItem[];
  onRefresh: () => Promise<void>;
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

export function useTargetsState(props: Props) {
  const { tenantId, certs, cas, targets, onRefresh, onFirewallChange, pushToast } = props;
  const [busy, setBusy] = useState(false);
  const [templates, setTemplates] = useState<TargetTemplate[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [selectedType, setSelectedType] = useState<string>("");
  const [execMode, setExecMode] = useState<"direct" | "site_relay" | "agent_local">("direct");
  const [cfgValues, setCfgValues] = useState<Record<string, string | number | boolean>>({});
  const [credValues, setCredValues] = useState<Record<string, string>>({});
  async function loadViewData(signal?: AbortSignal) {
    if (!tenantId) return;
    try {
      const [tplList, agentList] = await Promise.all([
        apiRequest<TargetTemplate[]>("/api/v1/targets/templates", { signal }),
        apiRequest<AgentItem[]>("/api/v1/agents", { signal }),
      ]);
      if (signal?.aborted) return;
      const tpls = asArray(tplList);
      setTemplates(tpls);
      setAgents(asArray(agentList));
      if (tpls.length > 0 && !tpls.some((t) => t.type === selectedType)) {
        applyTemplateDefaults(tpls[0]);
      }
    } catch (err) {
      if (!isAbortError(err)) pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    const ac = new AbortController();
    void loadViewData(ac.signal);
    return () => ac.abort();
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
  return {
    certs,
    cas,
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
    loadViewData,
    applyTemplateDefaults,
  };
}

export type TargetsState = ReturnType<typeof useTargetsState>;
