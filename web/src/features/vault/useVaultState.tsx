import { useEffect, useState } from "react";
import { apiRequest, asArray, type CAItem, type CertItem, type CRLPublisherItem, type EABTokenItem } from "../../api";

export interface Props {
  tenantId: string;
  cas: CAItem[];
  certs: CertItem[];
  onChanged: () => void;
  pushToast: (kind: "ok" | "err", text: string) => void;
}

export function triggerDownloadFromBase64(filename: string, mime: string, b64: string) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const blob = new Blob([bytes], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function useVaultState(props: Props) {
  const { tenantId, cas, certs, onChanged, pushToast } = props;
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
  const [pubCAId, setPubCAId] = useState("");
  async function loadExtras() {
    if (!tenantId) return;
    try {
      const [pubs, eabs] = await Promise.all([
        apiRequest<CRLPublisherItem[]>("/api/v1/crl-publishers"),
        apiRequest<EABTokenItem[]>("/api/v1/acme/eab"),
      ]);
      setPublishers(asArray(pubs));
      setEabList(asArray(eabs));
      const sub = cas.find((c) => c.ca_type !== "root" && c.status === "active");
      if (sub && !pubCAId) setPubCAId(sub.id);
      const pending = cas.find((c) => c.status === "pending_csr");
      if (pending && !actCAId) setActCAId(pending.id);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }
  useEffect(() => {
    loadExtras();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tenantId, cas.length]);
  const pendingCSRCAs = cas.filter((c) => c.status === "pending_csr");
  return {
    cas,
    certs,
    onChanged,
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
    pubCAId,
    setPubCAId,
    loadExtras,
    pendingCSRCAs,
  };
}

export type VaultState = ReturnType<typeof useVaultState>;
