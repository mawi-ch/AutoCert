import React, { useState } from "react";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { Award } from "lucide-react";
import { apiRequest, previewSlug, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { usePkiCtx } from "../PkiContext";
import { crlBaseConfigured } from "../../wizard/useOnboarding";
import { PasswordConfirmFields } from "../../../components/PasswordConfirmFields";

export function PkiSetupTab() {
  const { t } = useI18n();
  const { token, busy, setBusy, selectedTenantId, cas, pushToast, loadTenantScopedData, sysSettings, navigate } = useApp();
  const { setRootBackupCard, setShowRootPass } = usePkiCtx();
  // Forms: PKI & Certs
  const [rcaSlug, setRcaSlug] = useState("");
  const [rcaCN, setRcaCN] = useState("");
  const [rcaOrg, setRcaOrg] = useState("");
  const [rcaOrgUnit, setRcaOrgUnit] = useState("");
  const [rcaCountry, setRcaCountry] = useState("");
  const [rcaLocality, setRcaLocality] = useState("");
  const [rcaYears, setRcaYears] = useState(15);
  const [rcaAlg, setRcaAlg] = useState("ECDSA-P384");
  const [rcaPass, setRcaPass] = useState("");
  const [scaParent, setScaParent] = useState("");
  const [scaPass, setScaPass] = useState("");
  const [scaSlug, setScaSlug] = useState("");
  const [scaCN, setScaCN] = useState("");
  const [scaOrg, setScaOrg] = useState("");
  const [scaOrgUnit, setScaOrgUnit] = useState("");
  const [scaCountry, setScaCountry] = useState("");
  const [scaAlg, setScaAlg] = useState("ECDSA-P256");
  const [scaYears, setScaYears] = useState(5);
  const [scaDomains, setScaDomains] = useState("");
  const [scaCustomCRLs, setScaCustomCRLs] = useState("");
  const [generatedCSR, setGeneratedCSR] = useState("");
  async function handleCreateRootCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await apiRequest<CAItem>("/api/v1/pki/root-ca", {
        method: "POST",
        body: {
          slug: previewSlug(rcaSlug || rcaCN),
          common_name: rcaCN,
          organization: rcaOrg,
          org_unit: rcaOrgUnit.trim(),
          country: rcaCountry.trim(),
          locality: rcaLocality.trim(),
          key_algorithm: rcaAlg,
          root_passphrase: rcaPass,
          validity_years: Number(rcaYears) || 15,
        },
      });
      setRootBackupCard({
        id: created.id,
        slug: created.slug,
        commonName: created.common_name || rcaCN,
        org: rcaOrg,
        keyAlg: rcaAlg,
        passphrase: rcaPass,
        certPem: created.cert_pem || "",
      });
      setShowRootPass(false);
      setRcaSlug("");
      setRcaCN("");
      setRcaPass("");
      pushToast("ok", t("pki.rootCaCreatedSealed"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleCreateSubCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const splitCSV = (raw: string) =>
        raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      const out = await apiRequest<CAItem>("/api/v1/pki/sub-ca", {
        method: "POST",
        body: {
          root_ca_id: scaParent,
          root_passphrase: scaPass,
          slug: previewSlug(scaSlug || scaCN),
          common_name: scaCN,
          organization: scaOrg.trim() || "AutoCert PKI",
          org_unit: scaOrgUnit.trim(),
          country: scaCountry.trim(),
          key_algorithm: scaAlg,
          validity_years: Number(scaYears) || 5,
          permitted_domains: splitCSV(scaDomains),
          custom_crl_urls: splitCSV(scaCustomCRLs),
        },
      });
      setScaPass("");
      setScaSlug("");
      setScaCN("");
      if (out.csr_pem) {
        setGeneratedCSR(out.csr_pem);
        pushToast("ok", t("pki.externalSubCaCsr"));
      } else {
        pushToast("ok", t("pki.issuingSubCaActivated", { common_name: out.common_name }));
      }
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const rootCAs = cas.filter((c) => c.ca_type === "root");
  return (
    <>
      <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Award className="w-4 h-4 text-sky-500" />
            {t("pki.n2TierPkiArchitecture")}
          </h3>
          <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/15 text-sky-700 dark:text-sky-300">
            {t("pki.supportsInternalRootCa")}
          </span>
        </div>
        <div className="overflow-x-auto">
          <svg viewBox="0 0 920 135" className="w-full min-w-[660px] h-auto select-none">
            <defs>
              <marker id="pkiArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
              </marker>
            </defs>
            <rect
              x="12"
              y="18"
              width="250"
              height="98"
              rx="12"
              className="fill-amber-50/70 dark:fill-amber-950/20 stroke-amber-500/70"
              strokeWidth="1.5"
            />
            <text x="28" y="42" className="fill-amber-900 dark:fill-amber-200 text-[12px] font-bold">
              {t("pki.n1RootCaOffline")}
            </text>
            <text x="28" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("pki.autocertRootArgon2idLocked")}
            </text>
            <text x="28" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("pki.externalXcaOpensslEasy")}
            </text>
            <text x="28" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              {t("pki.signsSubCasOnly")}
            </text>

            <rect
              x="335"
              y="18"
              width="250"
              height="98"
              rx="12"
              className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500"
              strokeWidth="1.6"
            />
            <text x="351" y="42" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">
              {t("pki.n2IssuingSubCa")}
            </text>
            <text x="351" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("pki.issuesTlsClientVpn")}
            </text>
            <text x="351" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("pki.internalAcmeServer8444")}
            </text>
            <text x="351" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              • {t("pki.publishesCrlOcsp8080")}
            </text>

            <rect
              x="658"
              y="18"
              width="248"
              height="98"
              rx="12"
              className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70"
              strokeWidth="1.5"
            />
            <text x="674" y="42" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">
              {t("pki.n3EndpointsServices")}
            </text>
            <text x="674" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • Firewalls, Proxmox, vCenter, NGINX
            </text>
            <text x="674" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("pki.windowsAdComputersUsers")}
            </text>
            <text x="674" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              • {t("pki.checkRevocationViaHttp")}
            </text>

            <line x1="262" y1="67" x2="331" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
            <line x1="585" y1="67" x2="654" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
          </svg>
        </div>
      </div>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Root CA */}
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-1">{t("pki.n1CreateOwnRoot")}</h3>
          <p className="text-xs text-slate-400 mb-4">{t("pki.lockedRootPassphraseArgon2id")}</p>
          {sysSettings && !crlBaseConfigured(sysSettings.public_crl_base_url) && (
            <p role="note" className="mb-3 p-2.5 rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-400/50 text-xs text-amber-900 dark:text-amber-100">
              {t("wizard.crlBaseLocalhost")}{" "}
              <button type="button" onClick={() => navigate("wizard", "internal/0")} className="underline font-semibold cursor-pointer">
                {t("dashboard.stepCrlBase")}
              </button>
            </p>
          )}
          <form onSubmit={handleCreateRootCA} className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <input
                placeholder={t("pki.commonNameEG")}
                value={rcaCN}
                onChange={(e) => setRcaCN(e.target.value)}
                required
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <input
                placeholder={t("pki.organizationEGExample")}
                value={rcaOrg}
                onChange={(e) => setRcaOrg(e.target.value)}
                required
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <input
                placeholder={t("pki.slugOptionalEG")}
                value={rcaSlug}
                onChange={(e) => setRcaSlug(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
              <select
                value={rcaAlg}
                onChange={(e) => setRcaAlg(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="ECDSA-P384">ECDSA P-384</option>
                <option value="RSA-4096">RSA 4096</option>
                <option value="ECDSA-P256">ECDSA P-256</option>
              </select>
              <KeyAlgorithmHint alg={rcaAlg} ca />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <input
                placeholder={t("pki.orgUnitOuOptional")}
                value={rcaOrgUnit}
                onChange={(e) => setRcaOrgUnit(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  placeholder={t("pki.countryCh")}
                  maxLength={2}
                  value={rcaCountry}
                  onChange={(e) => setRcaCountry(e.target.value.toUpperCase())}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <input
                  type="number"
                  min={5}
                  max={30}
                  value={rcaYears}
                  onChange={(e) => setRcaYears(Number(e.target.value))}
                  title={t("pki.validityYears")}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
            </div>
            <input
              placeholder={t("pki.localityOptionalEG")}
              value={rcaLocality}
              onChange={(e) => setRcaLocality(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
            <PasswordConfirmFields
              minLength={12}
              placeholder={t("pki.rootOfflinePassphraseMin")}
              value={rcaPass}
              onChange={setRcaPass}
              className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("pki.createRootCa")}
            </button>
          </form>
        </div>

        {/* Issuing Sub-CA */}
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-1">{t("pki.n2DeriveIssuingSub")}</h3>
          <p className="text-xs text-slate-400 mb-4">{t("pki.selectInternalRootCa")}</p>
          <form onSubmit={handleCreateSubCA} className="space-y-3">
            <select
              value={scaParent}
              onChange={(e) => setScaParent(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            >
              <option value="">{t("pki.externalCsrXcaOpenssl")}</option>
              {rootCAs.map((r) => (
                <option key={r.id} value={r.id}>
                  {t("pki.internalRootCa")} {r.common_name} ({r.slug})
                </option>
              ))}
            </select>
            {scaParent && (
              <input
                type="password"
                placeholder={t("pki.passphraseSelectedRootCa")}
                value={scaPass}
                onChange={(e) => setScaPass(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            )}
            <div className="grid grid-cols-2 gap-3">
              <input
                placeholder={t("pki.subCaCommonName")}
                value={scaCN}
                onChange={(e) => setScaCN(e.target.value)}
                required
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <input
                placeholder={t("pki.subCaSlugE")}
                value={scaSlug}
                onChange={(e) => setScaSlug(e.target.value)}
                required
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <input
                placeholder={t("pki.organizationO")}
                value={scaOrg}
                onChange={(e) => setScaOrg(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <input
                placeholder={t("pki.orgUnitOu")}
                value={scaOrgUnit}
                onChange={(e) => setScaOrgUnit(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <input
                placeholder={t("pki.countryCh")}
                maxLength={2}
                value={scaCountry}
                onChange={(e) => setScaCountry(e.target.value.toUpperCase())}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <select
                value={scaAlg}
                onChange={(e) => setScaAlg(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="ECDSA-P256">ECDSA P-256</option>
                <option value="ECDSA-P384">ECDSA P-384</option>
                <option value="RSA-4096">RSA 4096</option>
                <option value="RSA-2048">RSA 2048</option>
              </select>
              <KeyAlgorithmHint alg={scaAlg} ca />
              <input
                type="number"
                min={1}
                max={20}
                value={scaYears}
                onChange={(e) => setScaYears(Number(e.target.value))}
                title={t("pki.validityYears")}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input
                placeholder={t("pki.permittedDnsDomainsOptional")}
                value={scaDomains}
                onChange={(e) => setScaDomains(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
              />
              <input
                placeholder={t("pki.customCrlUrlsOptional")}
                value={scaCustomCRLs}
                onChange={(e) => setScaCustomCRLs(e.target.value)}
                className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {scaParent ? t("pki.signActivateIssuingSub") : t("pki.generateSubCaCsr")}
            </button>
          </form>
          {generatedCSR && (
            <pre className="mt-3 p-3 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">
              {generatedCSR}
            </pre>
          )}
        </div>
      </div>
    </>
  );
}
