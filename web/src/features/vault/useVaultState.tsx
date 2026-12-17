import { useEffect, useState } from "react";
import { apiRequest, asArray, isAbortError, type AgentItem, type CAItem, type CertItem, type CRLPublisherItem, type EABTokenItem } from "../../api";
import { triggerBase64Download } from "../../lib/download";

export interface Props {
  tenantId: string;
  cas: CAItem[];
  certs: CertItem[];
  onChanged: () => void;
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", text: string) => void;
}

export const triggerDownloadFromBase64 = triggerBase64Download;

export function useVaultState(props: Props) {
  const { tenantId, cas, certs, onChanged, onFirewallChange, pushToast } = props;
  const [busy, setBusy] = useState(false);
  // Selected certificate detail & export modal
  const [selectedCert, setSelectedCert] = useState<CertItem | null>(null);
  const [pfxExportPass, setPfxExportPass] = useState("");
  // Import Certificate Modal
  const [showImport, setShowImport] = useState(false);
  // External AD-CS Sub-CA Activation
  const [actCAId, setActCAId] = useState("");
  // CRL Publishers & EAB
  const [publishers, setPublishers] = useState<CRLPublisherItem[]>([]);
  const [eabList, setEabList] = useState<EABTokenItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [pubCAId, setPubCAId] = useState("");
  async function loadExtras(signal?: AbortSignal) {
    if (!tenantId) return;
    try {
      const [pubs, eabs, ags] = await Promise.all([
        apiRequest<CRLPublisherItem[]>("/api/v1/crl-publishers", { signal }),
        apiRequest<EABTokenItem[]>("/api/v1/acme/eab", { signal }),
        apiRequest<AgentItem[]>("/api/v1/agents", { signal }).catch((): AgentItem[] => []),
      ]);
      if (signal?.aborted) return;
      setPublishers(asArray(pubs));
      setEabList(asArray(eabs));
      setAgents(asArray(ags));
      const sub = cas.find((c) => c.ca_type !== "root" && c.status === "active");
      setPubCAId((prev) => (cas.some((c) => c.id === prev) ? prev : sub?.id || ""));
      const pending = cas.find((c) => c.status === "pending_csr");
      setActCAId((prev) => (cas.some((c) => c.id === prev && c.status === "pending_csr") ? prev : pending?.id || ""));
    } catch (err) {
      if (!isAbortError(err)) pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    setSelectedCert(null);
    setPubCAId("");
    setActCAId("");
  }, [tenantId]);
  useEffect(() => {
    const ac = new AbortController();
    void loadExtras(ac.signal);
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId, cas.length]);
  const pendingCSRCAs = cas.filter((c) => c.status === "pending_csr");
  return {
    cas,
    certs,
    onChanged,
    onFirewallChange,
    pushToast,
    busy,
    setBusy,
    selectedCert,
    setSelectedCert,
    pfxExportPass,
    setPfxExportPass,
    showImport,
    setShowImport,
    actCAId,
    setActCAId,
    publishers,
    eabList,
    agents,
    pubCAId,
    setPubCAId,
    loadExtras,
    pendingCSRCAs,
  };
}

export type VaultState = ReturnType<typeof useVaultState>;
