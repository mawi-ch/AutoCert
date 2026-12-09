import { useI18n } from "../../i18n";
import { Shield, Award, Upload, Share2 } from "lucide-react";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useApp } from "../../app/AppContext";
import { useEffect } from "react";
import { PkiRootTab } from "./tabs/PkiRootTab";
import { PkiSubCaTab } from "./tabs/PkiSubCaTab";
import { PkiOverviewTab } from "./tabs/PkiOverviewTab";
import { useVaultState } from "../vault/useVaultState";
import { VaultContext } from "../vault/VaultContext";
import { VaultSubCaSigningTab } from "../vault/tabs/VaultSubCaSigningTab";
import { VaultCrlPublishersTab } from "../vault/tabs/VaultCrlPublishersTab";
import { usePkiState } from "./usePkiState";
import { PkiContext } from "./PkiContext";
import { RootBackupModal } from "./RootBackupModal";
import { CrlBaseCallout } from "../../components/CrlBaseCallout";

export function PkiView() {
  const { t } = useI18n();
  const { cas, certs, pushToast, selectedTenantId, token, loadTenantScopedData, subTab, navigate } = useApp();
  const state = usePkiState();
  // Activating an external sub-CA and CRL publishers belong to the CA but use the state of the certificate vault.
  const vault = useVaultState({
    tenantId: selectedTenantId,
    cas,
    certs,
    onChanged: () => void loadTenantScopedData(selectedTenantId, token),
    pushToast,
  });
  const [pkiSubTab, setPkiSubTab] = useSubTab(["overview", "root", "sub", "adcs", "crl"] as const);
  // Redirect the old address #/pki/setup (bookmarks, docs) to the root CA page.
  useEffect(() => {
    if (subTab === "setup") navigate("pki", "root");
  }, [subTab, navigate]);

  return (
    <PkiContext.Provider value={state}>
     <VaultContext.Provider value={vault}>
      <>
        <div className="space-y-6">
          {/* Sub-navigation for the internal CA */}
          <div className="space-y-4">
            <div>
              <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
                <Award className="w-6 h-6 text-sky-500" /> {t("common.internalCa")}
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">{t("pki.n2TierPkiManagement")}</p>
            </div>
            <SubTabBar
              activeId={pkiSubTab}
              onChange={setPkiSubTab}
              tabs={[
                {
                  id: "overview",
                  label: t("pki.casIssueCert"),
                  count: cas.length,
                  icon: <Award className="w-3.5 h-3.5" />,
                },
                {
                  id: "root",
                  label: t("pki.tabRoot"),
                  icon: <Shield className="w-3.5 h-3.5" />,
                },
                {
                  id: "sub",
                  label: t("pki.tabSubCa"),
                  icon: <Shield className="w-3.5 h-3.5" />,
                },
                {
                  id: "adcs",
                  label: t("vault.offlineRootAdCs"),
                  count: vault.pendingCSRCAs.length,
                  icon: <Upload className="w-3.5 h-3.5" />,
                },
                {
                  id: "crl",
                  label: t("vault.crlPublishersAdCdp"),
                  count: vault.publishers.length,
                  icon: <Share2 className="w-3.5 h-3.5" />,
                },
              ]}
            />
          </div>

          {pkiSubTab === "overview" && !cas.some((c) => c.ca_type !== "root" && c.status === "active") && (
            <div
              role="status"
              className="p-4 rounded-2xl border border-amber-500/40 bg-amber-500/10 text-sm flex flex-wrap items-center justify-between gap-3"
            >
              <span className="min-w-0">{t("pki.noActiveSubCaHint")}</span>
              <button
                onClick={() => setPkiSubTab("sub")}
                className="shrink-0 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("pki.goToSetup")}
              </button>
            </div>
          )}

          {/* The CRL/OCSP/AIA URL is fixed in the certificate: warn before issuing as long as it points to localhost. */}
          {["overview", "root", "sub"].includes(pkiSubTab) && <CrlBaseCallout />}

          {pkiSubTab === "root" && <PkiRootTab />}
          {pkiSubTab === "sub" && <PkiSubCaTab />}

          {/* CA List (Sub-Tab overview) */}
          {pkiSubTab === "overview" && <PkiOverviewTab />}

          {pkiSubTab === "adcs" && <VaultSubCaSigningTab />}
          {pkiSubTab === "crl" && <VaultCrlPublishersTab />}
        </div>
        <RootBackupModal />
      </>
     </VaultContext.Provider>
    </PkiContext.Provider>
  );
}
