import { useI18n } from "../../i18n";
import { Shield, Award, Upload, Share2 } from "lucide-react";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useApp } from "../../app/AppContext";
import { PkiSetupTab } from "./tabs/PkiSetupTab";
import { PkiOverviewTab } from "./tabs/PkiOverviewTab";
import { useVaultState } from "../vault/useVaultState";
import { VaultContext } from "../vault/VaultContext";
import { VaultSubCaSigningTab } from "../vault/tabs/VaultSubCaSigningTab";
import { VaultCrlPublishersTab } from "../vault/tabs/VaultCrlPublishersTab";
import { usePkiState } from "./usePkiState";
import { PkiContext } from "./PkiContext";

export function PkiView() {
  const { t } = useI18n();
  const { cas, certs, pushToast, selectedTenantId, token, loadTenantScopedData } = useApp();
  const state = usePkiState();
  // Externe Sub-CA aktivieren und CRL-Publisher gehören zur CA, nutzen aber den Zustand des Zertifikats-Tresors.
  const vault = useVaultState({
    tenantId: selectedTenantId,
    cas,
    certs,
    onChanged: () => void loadTenantScopedData(selectedTenantId, token),
    pushToast,
  });
  const { rootBackupCard, setRootBackupCard, showRootPass, setShowRootPass } = state;
  const [pkiSubTab, setPkiSubTab] = useSubTab(["overview", "setup", "adcs", "crl"] as const);

  return (
    <PkiContext.Provider value={state}>
     <VaultContext.Provider value={vault}>
      <>
        <div className="space-y-6">
          {/* Sub-Navigation für Interne CA */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
                <Award className="w-6 h-6 text-sky-500" /> {t("pki.internalCaCertificates")}
              </h2>
              <p className="text-sm text-slate-500 dark:text-slate-400">{t("pki.n2TierPkiManagement")}</p>
            </div>
            <SubTabBar
              activeId={pkiSubTab}
              onChange={setPkiSubTab}
              tabs={[
                {
                  id: "overview",
                  label: `1. ${t("pki.casIssueCert")}`,
                  count: cas.length,
                  icon: <Award className="w-3.5 h-3.5" />,
                },
                {
                  id: "setup",
                  label: `2. ${t("pki.rootSubCaSetup")}`,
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
                onClick={() => setPkiSubTab("setup")}
                className="shrink-0 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("pki.goToSetup")}
              </button>
            </div>
          )}

          {/* Grafische 2-Tier PKI-Hierarchie (nur im Setup-Tab) */}
          {pkiSubTab === "setup" && <PkiSetupTab />}

          {/* CA List (Sub-Tab overview) */}
          {pkiSubTab === "overview" && <PkiOverviewTab />}

          {pkiSubTab === "adcs" && <VaultSubCaSigningTab />}
          {pkiSubTab === "crl" && <VaultCrlPublishersTab />}
        </div>
        {rootBackupCard && (
          <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
            <div className="w-full max-w-2xl rounded-2xl bg-white dark:bg-slate-900 border border-amber-500/50 shadow-2xl p-6 space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <h3 className="text-lg font-bold text-amber-600 dark:text-amber-400">
                    {t("app.rootCaEmergencyBackup")}
                  </h3>
                  <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">{t("app.storeTheseRootCa")}</p>
                </div>
                <button
                  type="button"
                  onClick={() => setRootBackupCard(null)}
                  className="px-2.5 py-1 rounded-lg text-xs font-semibold bg-slate-200 dark:bg-slate-800 cursor-pointer"
                >
                  ✕
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs bg-slate-50 dark:bg-slate-950 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800">
                <div>
                  <span className="text-slate-500">ID:</span> <code className="font-mono">{rootBackupCard.id}</code>
                </div>
                <div>
                  <span className="text-slate-500">Slug:</span> <code className="font-mono">{rootBackupCard.slug}</code>
                </div>
                <div>
                  <span className="text-slate-500">{t("app.commonName")}</span>{" "}
                  <strong>{rootBackupCard.commonName}</strong>
                </div>
                <div>
                  <span className="text-slate-500">{t("app.algorithm")}</span>{" "}
                  <code className="font-mono">{rootBackupCard.keyAlg}</code>
                </div>
                <div className="sm:col-span-2 flex items-center justify-between gap-2 pt-1 border-t border-slate-200 dark:border-slate-800">
                  <span>
                    <span className="text-slate-500">{t("app.rootPassphrase")} </span>
                    <code className="font-mono font-semibold">
                      {showRootPass ? rootBackupCard.passphrase : "••••••••••••••••"}
                    </code>
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowRootPass((v) => !v)}
                    className="px-2 py-1 rounded-md bg-slate-200 dark:bg-slate-800 text-[11px] font-semibold cursor-pointer"
                  >
                    {showRootPass ? t("app.hide") : t("app.show")}
                  </button>
                </div>
              </div>
              {rootBackupCard.certPem && (
                <div>
                  <div className="text-xs font-semibold mb-1">{t("app.rootCertificatePem")}</div>
                  <pre className="p-3 rounded-xl bg-slate-950 text-[11px] text-emerald-300 overflow-x-auto max-h-40">
                    {rootBackupCard.certPem}
                  </pre>
                </div>
              )}
              <div className="flex flex-wrap justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => {
                    const text = `AutoCert Root-CA Backup\nID: ${rootBackupCard.id}\nSlug: ${rootBackupCard.slug}\nCN: ${rootBackupCard.commonName}\nOrg: ${rootBackupCard.org}\nAlgorithm: ${rootBackupCard.keyAlg}\nPassphrase: ${rootBackupCard.passphrase}\n\n${rootBackupCard.certPem}`;
                    navigator.clipboard.writeText(text);
                    pushToast("ok", t("app.rootCaBackupData"));
                  }}
                  className="px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                >
                  {t("app.copyClipboard")}
                </button>
                <button
                  type="button"
                  onClick={() => window.print()}
                  className="px-3.5 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
                >
                  {t("app.printPdf")}
                </button>
                <button
                  type="button"
                  onClick={() => setRootBackupCard(null)}
                  className="px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 text-xs font-semibold cursor-pointer"
                >
                  {t("app.understoodClose")}
                </button>
              </div>
            </div>
          </div>
        )}
      </>
     </VaultContext.Provider>
    </PkiContext.Provider>
  );
}
