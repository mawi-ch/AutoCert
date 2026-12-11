import { useState, useEffect } from "react";
import { useApp } from "../../app/AppContext";

export function usePkiState() {
  const { cas } = useApp();
  const [rootBackupCard, setRootBackupCard] = useState<{
    id: string;
    slug: string;
    commonName: string;
    org: string;
    keyAlg: string;
    passphrase: string;
    certPem: string;
  } | null>(null);
  const [showRootPass, setShowRootPass] = useState(false);
  const [certSubCA, setCertSubCA] = useState("");
  const [eabSubCA, setEabSubCA] = useState("");
  // Default: preselect the first active issuing sub-CA as soon as the CA list is loaded.
  useEffect(() => {
    const activeSub = cas.find((c) => c.ca_type !== "root" && c.status === "active");
    if (activeSub) {
      setCertSubCA((prev) => prev || activeSub.id);
      setEabSubCA((prev) => prev || activeSub.id);
    }
  }, [cas]);
  const subCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");
  return {
    rootBackupCard,
    setRootBackupCard,
    showRootPass,
    setShowRootPass,
    certSubCA,
    setCertSubCA,
    eabSubCA,
    setEabSubCA,
    subCAs,
  };
}

export type PkiState = ReturnType<typeof usePkiState>;
