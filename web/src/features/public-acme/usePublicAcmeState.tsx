import { useEffect, useState } from "react";
import { apiRequest, asArray, type ProviderTemplate, type DNSProviderItem, type ACMEAccountItem } from "../../api";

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
  async function loadAll() {
    if (!tenantId) return;
    try {
      const [tmpls, provs, accs] = await Promise.all([
        apiRequest<ProviderTemplate[]>("/api/v1/dns-providers/templates"),
        apiRequest<DNSProviderItem[]>("/api/v1/dns-providers"),
        apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts"),
      ]);
      const safeT = asArray(tmpls);
      const safeP = asArray(provs);
      const safeA = asArray(accs);
      setTemplates(safeT);
      setProviders(safeP);
      setAccounts(safeA);
      if (safeP.length > 0 && !ordDnsId) setOrdDnsId(safeP[0].id);
      if (safeA.length > 0 && !ordAccId) setOrdAccId(safeA[0].id);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    loadAll();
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
