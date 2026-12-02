import React, { useState, useEffect } from "react";
import { useI18n } from "../../i18n";
import { Shield, Award, Copy, KeyRound } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useConfirm } from "../../components/ConfirmDialog";
import { useCan } from "../../lib/permissions";
import { revokeReasonOptions } from "./revocationReasons";
import { apiRequest, previewSlug, type CAItem } from "../../api";
import { useApp } from "../../app/AppContext";

export function PkiView() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { token, busy, setBusy, selectedTenantId, summary, cas, certs, pushToast, loadTenantScopedData } = useApp();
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

  // Standard: erste aktive Issuing Sub-CA vorauswählen, sobald die CA-Liste geladen ist.
  useEffect(() => {
    const activeSub = cas.find((c) => c.ca_type !== "root" && c.status === "active");
    if (activeSub) {
      setCertSubCA((prev) => prev || activeSub.id);
      setEabSubCA((prev) => prev || activeSub.id);
    }
  }, [cas]);
  const [pkiSubTab, setPkiSubTab] = useState<"overview" | "setup" | "eab">("overview");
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
  const [certName, setCertName] = useState("");
  const [certProfile, setCertProfile] = useState("tls_server");
  const [certKeyAlg, setCertKeyAlg] = useState("ECDSA-P256");
  const [certCN, setCertCN] = useState("");
  const [certSANs, setCertSANs] = useState("");
  const [certSANIPs, setCertSANIPs] = useState("");
  const [certSANEmails, setCertSANEmails] = useState("");
  const [certSubjOrg, setCertSubjOrg] = useState("");
  const [certSubjOU, setCertSubjOU] = useState("");
  const [certSubjCountry, setCertSubjCountry] = useState("");
  const [certOwner, setCertOwner] = useState("");
  const [certNotes, setCertNotes] = useState("");
  const [certDays, setCertDays] = useState(90);
  const [eabDesc, setEabDesc] = useState("");
  const [eabDomains, setEabDomains] = useState("");
  const [eabSnippet, setEabSnippet] = useState("");
  function downloadPEMFile(filename: string, content: string) {
    const blob = new Blob([content], { type: "application/x-x509-ca-cert" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }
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
  async function handleIssueInternalCert(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const splitCSV = (raw: string) =>
        raw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
      await apiRequest("/api/v1/certificates/internal", {
        method: "POST",
        body: {
          name: certName,
          sub_ca_id: certSubCA,
          profile: certProfile,
          common_name: certCN,
          san_dns: splitCSV(certSANs),
          san_ips: splitCSV(certSANIPs),
          san_emails: splitCSV(certSANEmails),
          key_algorithm: certKeyAlg,
          subject_org: certSubjOrg.trim(),
          subject_ou: certSubjOU.trim(),
          subject_country: certSubjCountry.trim(),
          owner: certOwner.trim(),
          notes: certNotes.trim(),
          validity_days: Number(certDays) || 90,
        },
      });
      setCertName("");
      setCertCN("");
      setCertSANs("");
      setCertSANIPs("");
      setCertSANEmails("");
      setCertSubjOrg("");
      setCertSubjOU("");
      setCertSubjCountry("");
      setCertOwner("");
      setCertNotes("");
      pushToast("ok", t("pki.certificateSignedStoredSuccessfully"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleRevokeCert(certId: string) {
    const target = certs.find((c) => c.id === certId);
    const cn = target?.common_name ?? certId;
    const decision = await confirm({
      title: t("common.revokeCertificate"),
      message: t("pki.revokedIrreversiblyCrlRegenerated", { cn }),
      confirmLabel: t("common.revoke"),
      requireText: cn,
      select: { label: t("pki.revocationReason"), options: revokeReasonOptions(t), defaultValue: "0" },
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/certificates/${certId}/revoke`, {
        method: "POST",
        body: { reason: Number(decision.value ?? 0) },
      });
      pushToast("ok", t("pki.certificateRevokedCrlOcsp"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleCreateEAB(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{
        kid: string;
        hmac_key: string;
        directory_url: string;
        allowed_domains: string[];
      }>("/api/v1/acme/eab", {
        method: "POST",
        body: {
          sub_ca_id: eabSubCA,
          description: eabDesc,
          allowed_domains: eabDomains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          allowed_cidrs: [],
          allow_preauthorized: true,
        },
      });
      setEabSnippet(
        `# ACME Directory URL (Port 8444):\n${out.directory_url}\n\n` +
          `# EAB Key ID:   ${out.kid}\n# EAB HMAC Key: ${out.hmac_key}\n\n` +
          `# Synology / Linux (certbot):\ncertbot certonly --standalone --server "${out.directory_url}" \\\n  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" -d ${out.allowed_domains[0]}\n\n` +
          `# Windows (win-acme):\nwacs.exe --baseuri "${out.directory_url}" --eab-key-identifier "${out.kid}" --eab-key "${out.hmac_key}" --target manual --host ${out.allowed_domains[0]}`
      );
      pushToast("ok", t("pki.acmeEabProvisionerToken"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const rootCAs = cas.filter((c) => c.ca_type === "root");
  const subCAs = cas.filter((c) => c.ca_type !== "root");
  return (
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
                id: "eab",
                label: `3. ${t("pki.internalAcmeEab")}`,
                icon: <KeyRound className="w-3.5 h-3.5" />,
              },
            ]}
          />
        </div>

        {/* Grafische 2-Tier PKI-Hierarchie (nur im Setup-Tab) */}
        {pkiSubTab === "setup" && (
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
        )}

        {pkiSubTab === "setup" && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Root CA */}
            <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
              <h3 className="text-base font-bold mb-1">{t("pki.n1CreateOwnRoot")}</h3>
              <p className="text-xs text-slate-400 mb-4">{t("pki.lockedRootPassphraseArgon2id")}</p>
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
                <input
                  type="password"
                  minLength={12}
                  placeholder={t("pki.rootOfflinePassphraseMin")}
                  value={rcaPass}
                  onChange={(e) => setRcaPass(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
        )}

        {/* CA List (Sub-Tab overview) */}
        {pkiSubTab === "overview" && (
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">{t("pki.existingCasRevocationEndpoints")}</h3>
            {cas.length === 0 ? (
              <p className="text-sm text-slate-400">{t("pki.caCreatedTenantYet")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                      <th className="py-2">{t("pki.nameSlug")}</th>
                      <th className="py-2">{t("pki.type")}</th>
                      <th className="py-2">{t("common.status")}</th>
                      <th className="py-2">{t("pki.crlOcspEndpoints")}</th>
                      <th className="py-2">{t("pki.publicDownloadGpoIntune")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {cas.map((ca) => (
                      <tr key={ca.id}>
                        <td className="py-3 font-medium">
                          {ca.common_name} <code className="text-xs text-sky-400 ml-1">({ca.slug})</code>
                        </td>
                        <td className="py-3 text-xs font-mono">{ca.ca_type}</td>
                        <td className="py-3">
                          <span className="px-2 py-0.5 text-xs rounded-full bg-emerald-500/15 text-emerald-400">
                            {ca.status}
                          </span>
                        </td>
                        <td className="py-3 text-xs font-mono text-slate-400">
                          http://localhost:8080/crl/{ca.slug}.crl · /ocsp/{ca.slug}
                        </td>
                        <td className="py-3">
                          <div className="flex flex-wrap gap-1.5">
                            {ca.cert_pem && (
                              <button
                                type="button"
                                onClick={() => downloadPEMFile(`${ca.slug}.crt`, ca.cert_pem || "")}
                                className="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold cursor-pointer"
                              >
                                {t("pki.publicCrt")}
                              </button>
                            )}
                            {ca.chain_pem && ca.ca_type !== "root" && (
                              <button
                                type="button"
                                onClick={() => downloadPEMFile(`${ca.slug}-chain.pem`, ca.chain_pem || "")}
                                className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
                              >
                                {t("pki.chainPem")}
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <details className="mt-4 rounded-xl border border-sky-500/30 bg-sky-500/5 p-3.5 text-xs">
              <summary className="font-semibold text-sky-700 dark:text-sky-300 cursor-pointer select-none">
                {t("pki.distributingPublicCaCertificates")}
              </summary>
              <div className="mt-2.5 grid grid-cols-1 md:grid-cols-3 gap-3 text-slate-700 dark:text-slate-300">
                <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="font-bold mb-1">Windows AD (GPO)</div>
                  <p>{t("pki.computerConfigurationPoliciesWindows")}</p>
                </div>
                <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="font-bold mb-1">Microsoft Intune</div>
                  <p>{t("pki.devicesConfigurationCreateProfile")}</p>
                </div>
                <div className="p-2.5 rounded-lg bg-white/70 dark:bg-slate-950/60 border border-slate-200 dark:border-slate-800">
                  <div className="font-bold mb-1">Linux / macOS / Appliances</div>
                  <p>{t("pki.linuxCopyCrtUsr")}</p>
                </div>
              </div>
            </details>
          </div>
        )}

        {/* Issue Cert (overview) & EAB (eab) */}
        {pkiSubTab === "overview" && (
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
            <h3 className="text-base font-bold mb-3">{t("pki.issueInternalCertificate")}</h3>
            <form onSubmit={handleIssueInternalCert} className="space-y-3">
              <select
                value={certSubCA}
                onChange={(e) => setCertSubCA(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              >
                <option value="">{t("common.selectActiveIssuingSub")}</option>
                {subCAs.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.common_name} ({s.slug})
                  </option>
                ))}
              </select>
              <div className="grid grid-cols-2 gap-3">
                <input
                  placeholder={t("pki.displayNameEG")}
                  value={certName}
                  onChange={(e) => setCertName(e.target.value)}
                  required
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
                <select
                  value={certProfile}
                  onChange={(e) => setCertProfile(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="tls_server">TLS Server</option>
                  <option value="tls_server_client">TLS Server + Client (mTLS)</option>
                  <option value="domain_controller">Windows DC (LDAPS + KDC)</option>
                  <option value="exchange_mail">Microsoft Exchange</option>
                  <option value="nps_radius">Windows NPS (RADIUS 802.1X)</option>
                  <option value="tls_client">TLS Client (Agent mTLS)</option>
                </select>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <input
                  placeholder={t("pki.commonNameFqdnE")}
                  value={certCN}
                  onChange={(e) => setCertCN(e.target.value)}
                  required
                  className="sm:col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <select
                  value={certKeyAlg}
                  onChange={(e) => setCertKeyAlg(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                >
                  <option value="ECDSA-P256">ECDSA P-256</option>
                  <option value="ECDSA-P384">ECDSA P-384</option>
                  <option value="RSA-2048">RSA 2048</option>
                  <option value="RSA-4096">RSA 4096</option>
                </select>
              </div>
              <div className="grid grid-cols-3 gap-3">
                <input
                  placeholder={t("pki.dnsSansCommaSeparated")}
                  value={certSANs}
                  onChange={(e) => setCertSANs(e.target.value)}
                  className="col-span-2 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <input
                  type="number"
                  value={certDays}
                  onChange={(e) => setCertDays(Number(e.target.value))}
                  placeholder={t("pki.days")}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <input
                  placeholder={t("pki.ipSansEG")}
                  value={certSANIPs}
                  onChange={(e) => setCertSANIPs(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <input
                  placeholder={t("pki.emailSansEG")}
                  value={certSANEmails}
                  onChange={(e) => setCertSANEmails(e.target.value)}
                  className="px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
              </div>
              <details className="rounded-xl border border-slate-200 dark:border-slate-800 px-3 py-2 bg-slate-50/70 dark:bg-slate-950/60">
                <summary className="text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer select-none">
                  {t("pki.optionalSubjectCmdbFields")}
                </summary>
                <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    placeholder={t("pki.organizationO")}
                    value={certSubjOrg}
                    onChange={(e) => setCertSubjOrg(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <input
                    placeholder={t("pki.orgUnitOu")}
                    value={certSubjOU}
                    onChange={(e) => setCertSubjOU(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <input
                    placeholder={t("pki.countryCEG")}
                    value={certSubjCountry}
                    onChange={(e) => setCertSubjCountry(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
                  <input
                    placeholder={t("pki.responsibleOwner")}
                    value={certOwner}
                    onChange={(e) => setCertOwner(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                  <input
                    placeholder={t("pki.notesTicketRef")}
                    value={certNotes}
                    onChange={(e) => setCertNotes(e.target.value)}
                    className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
                  />
                </div>
              </details>
              <button
                type="submit"
                disabled={busy || subCAs.length === 0}
                className="w-full py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                {t("pki.issueCertificateNow")}
              </button>
            </form>
          </div>
        )}

        {pkiSubTab === "eab" && (
          <div className="space-y-4 max-w-3xl">
            <div className="p-4 rounded-2xl bg-sky-500/10 border border-sky-500/30 text-xs space-y-1.5">
              <div className="font-bold text-sky-800 dark:text-sky-200">{t("pki.internalAcmeVsPublic")}</div>
              <p className="text-slate-700 dark:text-slate-300">{t("pki.selectionGuessedDomainName")}</p>
              <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
                <li>{t("pki.internalCertOwnIssuing")}</li>
                <li>{t("pki.publicCertLetS")}</li>
              </ul>
            </div>
            <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
              <h3 className="text-base font-bold mb-3">{t("pki.internalAcmeEabGenerator")}</h3>
              <form onSubmit={handleCreateEAB} className="space-y-3">
                <select
                  value={eabSubCA}
                  onChange={(e) => setEabSubCA(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("pki.selectIssuingSubCa")}</option>
                  {subCAs.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.common_name} ({s.slug})
                    </option>
                  ))}
                </select>
                <input
                  placeholder={t("pki.descriptionEGSynology")}
                  value={eabDesc}
                  onChange={(e) => setEabDesc(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
                <input
                  placeholder={t("pki.allowedFqdnsWildcardsE")}
                  value={eabDomains}
                  onChange={(e) => setEabDomains(e.target.value)}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                />
                <button
                  type="submit"
                  disabled={busy || subCAs.length === 0}
                  className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
                >
                  {t("pki.generateEabToken")}
                </button>
              </form>
              {eabSnippet && (
                <div className="mt-3 relative">
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(eabSnippet);
                      pushToast("ok", t("pki.commandsCopiedClipboard"));
                    }}
                    className="absolute top-2 right-2 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs cursor-pointer"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                  <pre className="p-3 rounded-xl bg-slate-950 text-xs text-sky-300 overflow-x-auto">{eabSnippet}</pre>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Certificates Table (overview) */}
        {pkiSubTab === "overview" && (
          <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h3 className="text-base font-bold mb-3">
              {t("pki.issuedCertificates")} ({certs.length})
            </h3>
            {certs.length === 0 ? (
              <p className="text-sm text-slate-400">{t("pki.certificatesIssuedYet")}</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-slate-400 border-b border-slate-800">
                      <th className="py-2">{t("common.name")}</th>
                      <th className="py-2">{t("common.commonName")}</th>
                      <th className="py-2">{t("pki.profile")}</th>
                      <th className="py-2">{t("common.validUntil")}</th>
                      <th className="py-2">{t("common.status")}</th>
                      <th className="py-2">{t("common.action")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {certs.map((c) => (
                      <tr key={c.id}>
                        <td className="py-3 font-medium">{c.name}</td>
                        <td className="py-3 font-mono text-xs text-sky-400">{c.common_name}</td>
                        <td className="py-3 text-xs">{c.profile}</td>
                        <td className="py-3 text-xs">{(c.not_after || "").slice(0, 10)}</td>
                        <td className="py-3">
                          <span
                            className={`px-2 py-0.5 text-xs rounded-full ${
                              c.status === "revoked"
                                ? "bg-rose-500/15 text-rose-400"
                                : "bg-emerald-500/15 text-emerald-400"
                            }`}
                          >
                            {c.status}
                          </span>
                        </td>
                        <td className="py-3">
                          {c.status !== "revoked" && can("revoke_cert") && (
                            <button
                              onClick={() => handleRevokeCert(c.id)}
                              className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 text-rose-300 text-xs font-semibold cursor-pointer"
                            >
                              {t("common.revoke")}
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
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
  );
}
