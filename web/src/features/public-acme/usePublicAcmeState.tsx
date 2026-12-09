import { useEffect, useState } from "react";
import { apiRequest, asArray, isAbortError, type ProviderTemplate, type DNSProviderItem, type ACMEAccountItem } from "../../api";

export interface Props {
  tenantId: string;
  onChanged: () => void;
  pushToast: (kind: "ok" | "err", text: string) => void;
}

export function usePublicAcmeState(props: Props) {
  const { tenantId, onChanged, pushToast } = props;
  const [busy, setBusy] = useState(false);
  const [templates, setTemplates] = useState<ProviderTemplate[]>([]);
  const [providers, setProviders] = useState<DNSProviderItem[]>([]);
  const [accounts, setAccounts] = useState<ACMEAccountItem[]>([]);
  const [ordAccId, setOrdAccId] = useState("");
  const [ordDnsId, setOrdDnsId] = useState("");
  async function loadAll(signal?: AbortSignal) {
    if (!tenantId) return;
    try {
      const [tmpls, provs, accs] = await Promise.all([
        apiRequest<ProviderTemplate[]>("/api/v1/dns-providers/templates", { signal }),
        apiRequest<DNSProviderItem[]>("/api/v1/dns-providers", { signal }),
        apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts", { signal }),
      ]);
      if (signal?.aborted) return;
      const safeT = asArray(tmpls);
      const safeP = asArray(provs);
      const safeA = asArray(accs);
      setTemplates(safeT);
      setProviders(safeP);
      setAccounts(safeA);
      setOrdDnsId((prev) => (safeP.some((p) => p.id === prev) ? prev : safeP[0]?.id || ""));
      setOrdAccId((prev) => (safeA.some((a) => a.id === prev) ? prev : safeA[0]?.id || ""));
    } catch (err) {
      if (!isAbortError(err)) pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    setOrdAccId("");
    setOrdDnsId("");
    const ac = new AbortController();
    void loadAll(ac.signal);
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId]);
  return {
    onChanged,
    pushToast,
    busy,
    setBusy,
    templates,
    providers,
    accounts,
    ordAccId,
    setOrdAccId,
    ordDnsId,
    setOrdDnsId,
    loadAll,
  };
}

export type PublicAcmeState = ReturnType<typeof usePublicAcmeState>;
