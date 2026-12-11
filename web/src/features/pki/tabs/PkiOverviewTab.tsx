import React, { useState } from "react";
import { X } from "lucide-react";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { apiRequest, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { usePkiCtx } from "../PkiContext";
import { CaCrlUrls } from "./CaCrlUrls";
import { Field } from "../../../components/Field";
import { CopyButton } from "../../../components/CopyButton";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { secretInputProps } from "../../../lib/noAutofill";
import { pkiInput, countryPattern } from "./PkiRootTab";
import { statusLabel } from "../../../lib/labels";
import { triggerTextDownload } from "../../../lib/download";
import {
  CertChainSection,
  CertChecksSection,
  CertDetailsSection,
  CertPemViewer,
  PqcBadge,
  type CertInspection,
} from "../../vault/CertInspectPanel";

function caStatusBadgeClass(status: string): string {
  switch (status) {
    case "active":
      return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
    case "locked_offline":
      return "bg-amber-500/15 text-amber-700 dark:text-amber-300";
    case "pending_csr":
      return "bg-sky-500/15 text-sky-600 dark:text-sky-400";
    case "revoked":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400";
    default:
      return "bg-slate-500/15 text-slate-500";
  }
}

export function PkiOverviewTab() {
  const { t, lang } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { token, busy, setBusy, selectedTenantId, cas, certs, pushToast, loadTenantScopedData, navigate, sysSettings } = useApp();
  const crlBase = (sysSettings?.public_crl_base_url || `http://${window.location.hostname}:8080`).replace(/\/+$/, "");
  const { certSubCA, setCertSubCA, subCAs } = usePkiCtx();
  const [issuanceMode, setIssuanceMode] = useState<"generate" | "csr">("generate");
  const [certName, setCertName] = useState("");
  const [certProfile, setCertProfile] = useState("tls_server");
  const [certKeyAlg, setCertKeyAlg] = useState("ECDSA-P256");
  const [certCN, setCertCN] = useState("");
  const [certSANs, setCertSANs] = useState("");
  const [certSANIPs, setCertSANIPs] = useState("");
  const [certSANEmails, setCertSANEmails] = useState("");
  const [certSubjOrg, setCertSubjOrg] = useState("");
  const [certSubjOU, setCertSubjOU] = useState("");
  const [certSubjLocality, setCertSubjLocality] = useState("");
  const [certSubjCountry, setCertSubjCountry] = useState("");
  const [certOwner, setCertOwner] = useState("");
  const [certNotes, setCertNotes] = useState("");
  const [certDays, setCertDays] = useState(90);
  const [certCSRPEM, setCertCSRPEM] = useState("");

  const [caAction, setCaAction] = useState<{ kind: "revoke_sub" | "refresh_root_crl"; ca: CAItem } | null>(null);
  const [caRootPass, setCaRootPass] = useState("");
  const [caRevokeReason, setCaRevokeReason] = useState(1);
  const [inspectCA, setInspectCA] = useState<CAItem | null>(null);
  const [caInspection, setCaInspection] = useState<CertInspection | null>(null);

  async function openCAInspect(ca: CAItem) {
    setInspectCA(ca);
    setCaInspection(null);
    try {
      const res = await apiRequest<CertInspection>(`/api/v1/pki/cas/${ca.id}/inspect`);
      setCaInspection(res);
    } catch (err) {
      pushToast("err", (err as Error).message);
      setInspectCA(null);
    }
  }

  const selectedSub = subCAs.find((s) => s.id === certSubCA);
  const maxLeafDays = selectedSub?.max_leaf_validity_days && selectedSub.max_leaf_validity_days > 0 ? selectedSub.max_leaf_validity_days : 397;

  function downloadPEMFile(filename: string, content: string, mime = "application/x-x509-ca-cert") {
    triggerTextDownload(filename, content, mime);
  }

  function handleCSRFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0];
    if (!f) return;
    const reader = new FileReader();
    reader.onload = () => setCertCSRPEM(String(reader.result || ""));
    reader.readAsText(f);
  }

  async function handleIssueInternalCert(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      if (issuanceMode === "csr") {
        await apiRequest("/api/v1/certificates/internal/csr", {
          method: "POST",
          body: {
            name: certName,
            sub_ca_id: certSubCA,
            profile: certProfile,
            csr_pem: certCSRPEM,
            owner: certOwner.trim(),
            notes: certNotes.trim(),
            validity_days: Number(certDays) || 90,
          },
        });
        setCertCSRPEM("");
      } else {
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
            subject_locality: certSubjLocality.trim(),
            subject_country: certSubjCountry.trim(),
            owner: certOwner.trim(),
            notes: certNotes.trim(),
            validity_days: Number(certDays) || 90,
          },
        });
      }
      setCertName("");
      setCertCN("");
      setCertSANs("");
      setCertSANIPs("");
      setCertSANEmails("");
      setCertSubjOrg("");
      setCertSubjOU("");
      setCertSubjLocality("");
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

  async function handleExecuteCAAction(e: React.FormEvent) {
    e.preventDefault();
    if (!caAction) return;
    if (caAction.kind === "revoke_sub") {
      const dec = await confirm({
        title: t("pki.revokeSubCa"),
        message: t("pki.subCaRevokeConfirm", { name: caAction.ca.common_name }),
        confirmLabel: t("pki.revokeSubCa"),
      });
      if (!dec.ok) return;
    }
    setBusy(true);
    try {
      if (caAction.kind === "revoke_sub") {
        await apiRequest(`/api/v1/pki/cas/${caAction.ca.id}/revoke`, {
          method: "POST",
          body: { root_passphrase: caRootPass, reason: caRevokeReason },
        });
        pushToast("ok", t("pki.subCaRevoked", { name: caAction.ca.common_name }));
      } else {
        await apiRequest(`/api/v1/pki/cas/${caAction.ca.id}/refresh-root-crl`, {
          method: "POST",
          body: { root_passphrase: caRootPass },
        });
        pushToast("ok", t("pki.rootCrlRefreshed", { name: caAction.ca.common_name }));
      }
      setCaAction(null);
      setCaRootPass("");
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleIssueOCSPResponder(ca: CAItem) {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/pki/cas/${ca.id}/ocsp-responder`, { method: "POST", body: { validity_days: 90 } });
      pushToast("ok", t("pki.ocspResponderIssued", { name: ca.common_name }));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const fmtDate = (iso?: string) => (iso ? new Date(iso).toLocaleDateString(lang) : "");
  const purposeLabel = (p?: string) => {
    switch (p) {
      case "tls_server":
        return t("pki.purposeTlsServer");
      case "tls_client_ad":
        return t("pki.purposeTlsClientAd");
      case "code_signing":
        return t("pki.purposeCodeSigning");
      default:
        return "";
    }
  };

  return (
    <>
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
                      <div>
                        {ca.common_name} <code className="text-xs text-sky-400 ml-1">({ca.slug})</code>
                      </div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400 font-normal flex flex-wrap gap-2 mt-0.5">
                        <span className="font-mono">{ca.key_algorithm}</span>
                        {ca.not_after && <span>{t("pki.caValidUntil", { date: fmtDate(ca.not_after) })}</span>}
                        {ca.purpose && ca.purpose !== "general" && (
                          <span className="px-1.5 py-0.2 rounded bg-sky-500/10 text-sky-600 dark:text-sky-300">{purposeLabel(ca.purpose)}</span>
                        )}
                        {ca.ocsp_responder_not_after && (
                          <span className="px-1.5 py-0.2 rounded bg-emerald-500/10 text-emerald-700 dark:text-emerald-300">
                            {t("pki.ocspResponderActiveBadge", { date: fmtDate(ca.ocsp_responder_not_after) })}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="py-3 text-xs">{statusLabel(t, ca.ca_type)}</td>
                    <td className="py-3">
                      <span className={`px-2 py-0.5 text-xs rounded-full ${caStatusBadgeClass(ca.status)}`}>
                        {statusLabel(t, ca.status)}
                      </span>
                    </td>
                    <td className="py-3 text-xs font-mono text-slate-400 min-w-0">
                      <CaCrlUrls ca={ca} crlBase={crlBase} />
                    </td>
                    <td className="py-3">
                      <div className="flex flex-wrap gap-1.5">
                        {ca.cert_pem && (
                          <>
                            <button
                              type="button"
                              onClick={() => downloadPEMFile(`${ca.slug}.crt`, ca.cert_pem || "")}
                              className="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold cursor-pointer"
                            >
                              {t("pki.publicCrt")}
                            </button>
                            <button
                              type="button"
                              onClick={() => void openCAInspect(ca)}
                              className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
                            >
                              {t("pki.inspectCaButton")}
                            </button>
                          </>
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
                        {ca.status === "pending_csr" && ca.csr_pem && (
                          <>
                            <CopyButton text={ca.csr_pem} />
                            <button
                              type="button"
                              onClick={() => downloadPEMFile(`${ca.slug}.csr`, ca.csr_pem || "", "application/pkcs10")}
                              className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
                            >
                              {t("pki.downloadCsr")}
                            </button>
                          </>
                        )}
                        {can("manage_pki") && ca.ca_type === "root" && (
                          <button
                            type="button"
                            onClick={() => {
                              setCaAction({ kind: "refresh_root_crl", ca });
                              setCaRootPass("");
                            }}
                            className="px-2.5 py-1 rounded-lg bg-amber-600/20 hover:bg-amber-600/30 text-amber-700 dark:text-amber-300 text-[11px] font-semibold cursor-pointer"
                          >
                            {t("pki.refreshRootCrl")}
                          </button>
                        )}
                        {can("manage_pki") && ca.ca_type !== "root" && ca.status === "active" && (
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleIssueOCSPResponder(ca)}
                            className="px-2.5 py-1 rounded-lg bg-emerald-600/15 hover:bg-emerald-600/25 text-emerald-700 dark:text-emerald-300 text-[11px] font-semibold cursor-pointer"
                          >
                            {ca.ocsp_responder_not_after ? t("pki.rotateOcspResponder") : t("pki.enableOcspResponder")}
                          </button>
                        )}
                        {can("manage_pki") && ca.ca_type === "issuing_subca" && ca.status === "active" && ca.parent_ca_id && (
                          <button
                            type="button"
                            onClick={() => {
                              setCaAction({ kind: "revoke_sub", ca });
                              setCaRootPass("");
                              setCaRevokeReason(1);
                            }}
                            className="px-2.5 py-1 rounded-lg bg-rose-600/20 hover:bg-rose-600/30 text-rose-700 dark:text-rose-300 text-[11px] font-semibold cursor-pointer"
                          >
                            {t("pki.revokeSubCa")}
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
        {caAction && (
          <form onSubmit={handleExecuteCAAction} className="mt-4 p-4 rounded-xl border border-amber-500/40 bg-amber-500/5 space-y-3">
            <div className="text-xs font-semibold">
              {caAction.kind === "revoke_sub" ? `${t("pki.revokeSubCa")}: ${caAction.ca.common_name}` : `${t("pki.refreshRootCrl")}: ${caAction.ca.common_name}`}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 items-end">
              <Field label={t("pki.passphraseSelectedRootCa")}>
                <input type="password" {...secretInputProps} required value={caRootPass} onChange={(e) => setCaRootPass(e.target.value)} className={pkiInput} />
              </Field>
              {caAction.kind === "revoke_sub" && (
                <Field label={t("pki.revokeReasonLabel")}>
                  <select value={caRevokeReason} onChange={(e) => setCaRevokeReason(Number(e.target.value))} className={pkiInput}>
                    <option value={1}>{t("pki.reasonKeyCompromise")}</option>
                    <option value={4}>{t("pki.reasonSuperseded")}</option>
                    <option value={5}>{t("pki.reasonCessation")}</option>
                    <option value={0}>{t("pki.reasonUnspecified")}</option>
                  </select>
                </Field>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                disabled={busy}
                className={`px-3.5 py-1.5 rounded-lg text-white text-xs font-semibold cursor-pointer ${caAction.kind === "revoke_sub" ? "bg-rose-600 hover:bg-rose-500" : "bg-sky-600 hover:bg-sky-500"}`}
              >
                {t("pki.caActionSubmit")}
              </button>
              <button type="button" onClick={() => setCaAction(null)} className="px-3.5 py-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 text-xs font-semibold cursor-pointer">
                {t("pki.crlUrlsCancel")}
              </button>
            </div>
          </form>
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
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <h3 className="text-base font-bold">{t("pki.issueInternalCertificate")}</h3>
          <div className="inline-flex rounded-xl bg-slate-100 dark:bg-slate-950 p-1 text-xs">
            <button
              type="button"
              onClick={() => setIssuanceMode("generate")}
              className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${issuanceMode === "generate" ? "bg-white dark:bg-slate-800 shadow-sm" : "text-slate-500"}`}
            >
              {t("pki.issuanceModeGenerate")}
            </button>
            <button
              type="button"
              onClick={() => setIssuanceMode("csr")}
              className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${issuanceMode === "csr" ? "bg-white dark:bg-slate-800 shadow-sm" : "text-slate-500"}`}
            >
              {t("pki.issuanceModeCsr")}
            </button>
          </div>
        </div>
        <form onSubmit={handleIssueInternalCert} className="space-y-3">
          <Field label={t("pki.fieldIssuingCa")}>
            <select value={certSubCA} onChange={(e) => setCertSubCA(e.target.value)} required className={pkiInput}>
              <option value="">{t("common.selectActiveIssuingSub")}</option>
              {subCAs.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.common_name} ({s.slug})
                </option>
              ))}
            </select>
          </Field>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t("pki.fieldDisplayName")} hint={t("pki.fieldDisplayNameHelp")}>
              <input placeholder={t("pki.displayNameEG")} value={certName} onChange={(e) => setCertName(e.target.value)} required={issuanceMode === "generate"} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldProfile")}>
              <select value={certProfile} onChange={(e) => setCertProfile(e.target.value)} className={pkiInput}>
                <option value="tls_server">TLS Server</option>
                <option value="tls_server_client">TLS Server + Client (mTLS)</option>
                <option value="domain_controller">Windows DC (LDAPS + KDC)</option>
                <option value="exchange_mail">Microsoft Exchange</option>
                <option value="nps_radius">Windows NPS (RADIUS 802.1X)</option>
                <option value="tls_client">TLS Client (Agent mTLS)</option>
                <option value="code_signing">Code Signing (Authenticode)</option>
              </select>
            </Field>
            {certProfile === "code_signing" && <p className="sm:col-span-2 text-[11px] text-slate-500 dark:text-slate-400">{t("pki.codeSigningHint")}</p>}
            {issuanceMode === "generate" ? (
              <>
                <Field label={t("pki.fieldCommonName")}>
                  <input placeholder={t("pki.commonNameFqdnE")} value={certCN} onChange={(e) => setCertCN(e.target.value)} required maxLength={64} className={`${pkiInput} font-mono`} />
                </Field>
                <Field label={t("pki.fieldKeyAlgorithm")}>
                  <select value={certKeyAlg} onChange={(e) => setCertKeyAlg(e.target.value)} className={`${pkiInput} font-mono`}>
                    <option value="ECDSA-P256">ECDSA P-256</option>
                    <option value="ECDSA-P384">ECDSA P-384</option>
                    <option value="Ed25519">Ed25519</option>
                    <option value="RSA-2048">RSA 2048</option>
                    <option value="RSA-4096">RSA 4096</option>
                  </select>
                </Field>
                <KeyAlgorithmHint alg={certKeyAlg} profile={certProfile} />
                <Field label={t("pki.fieldSanDns")} hint={t("pki.fieldSanDnsHelp")}>
                  <input placeholder={t("pki.dnsSansCommaSeparated")} value={certSANs} onChange={(e) => setCertSANs(e.target.value)} className={`${pkiInput} font-mono`} />
                </Field>
                <Field label={t("pki.fieldValidityDays", { max: maxLeafDays })}>
                  <input type="number" min={1} max={maxLeafDays} required value={certDays} onChange={(e) => setCertDays(Number(e.target.value))} className={pkiInput} />
                </Field>
                <Field label={t("pki.fieldSanIps")}>
                  <input placeholder={t("pki.ipSansEG")} value={certSANIPs} onChange={(e) => setCertSANIPs(e.target.value)} className={`${pkiInput} font-mono`} />
                </Field>
                <Field label={t("pki.fieldSanEmails")}>
                  <input placeholder={t("pki.emailSansEG")} value={certSANEmails} onChange={(e) => setCertSANEmails(e.target.value)} className={`${pkiInput} font-mono`} />
                </Field>
              </>
            ) : (
              <>
                <div className="sm:col-span-2 space-y-2">
                  <Field label={t("pki.csrPemLabel")}>
                    <textarea
                      rows={6}
                      required
                      value={certCSRPEM}
                      onChange={(e) => setCertCSRPEM(e.target.value)}
                      placeholder="-----BEGIN CERTIFICATE REQUEST-----"
                      className={`${pkiInput} font-mono text-xs`}
                    />
                  </Field>
                  <label className="inline-flex items-center gap-2 text-xs text-sky-600 dark:text-sky-400 cursor-pointer">
                    <span>{t("pki.csrUploadFile")}</span>
                    <input type="file" accept=".csr,.pem,.req" onChange={handleCSRFileUpload} className="sr-only" />
                  </label>
                </div>
                <Field label={t("pki.fieldValidityDays", { max: maxLeafDays })}>
                  <input type="number" min={1} max={maxLeafDays} required value={certDays} onChange={(e) => setCertDays(Number(e.target.value))} className={pkiInput} />
                </Field>
              </>
            )}
          </div>
          <details className="rounded-xl border border-slate-200 dark:border-slate-800 px-3 py-2 bg-slate-50/70 dark:bg-slate-950/60">
            <summary className="text-xs font-semibold text-slate-600 dark:text-slate-300 cursor-pointer select-none">
              {t("pki.optionalSubjectCmdbFields")}
            </summary>
            {issuanceMode === "generate" && (
              <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-4 gap-2">
                <Field label={t("pki.organizationO")}>
                  <input value={certSubjOrg} onChange={(e) => setCertSubjOrg(e.target.value)} maxLength={64} className={pkiInput} />
                </Field>
                <Field label={t("pki.orgUnitOu")}>
                  <input value={certSubjOU} onChange={(e) => setCertSubjOU(e.target.value)} maxLength={64} className={pkiInput} />
                </Field>
                <Field label={t("pki.localityShort")}>
                  <input value={certSubjLocality} onChange={(e) => setCertSubjLocality(e.target.value)} maxLength={128} className={pkiInput} />
                </Field>
                <Field label={t("pki.fieldCountry")}>
                  <input placeholder={t("pki.countryCh")} maxLength={2} pattern={countryPattern} value={certSubjCountry} onChange={(e) => setCertSubjCountry(e.target.value.toUpperCase())} className={`${pkiInput} font-mono`} />
                </Field>
              </div>
            )}
            <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-2">
              <Field label={t("pki.responsibleOwner")}>
                <input value={certOwner} onChange={(e) => setCertOwner(e.target.value)} className={pkiInput} />
              </Field>
              <Field label={t("pki.notesTicketRef")}>
                <input value={certNotes} onChange={(e) => setCertNotes(e.target.value)} className={pkiInput} />
              </Field>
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
      <div className="p-4 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-3">
        <span className="text-sm min-w-0">
          {t("pki.issuedCertificates")} ({certs.filter((c) => (c.source_type || "internal_ca") === "internal_ca").length})
        </span>
        <button
          type="button"
          onClick={() => navigate("vault", "internal_ca")}
          className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
        >
          {t("pki.openInInventory")}
        </button>
      </div>

      {inspectCA && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-3xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h3 className="text-lg font-bold break-words">{inspectCA.common_name}</h3>
                  {caInspection && <PqcBadge readiness={caInspection.pqc_readiness} />}
                </div>
                <p className="text-xs font-mono text-sky-600 dark:text-sky-400">{inspectCA.slug}</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setInspectCA(null);
                  setCaInspection(null);
                }}
                aria-label={t("pki.caInspectClose")}
                className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer shrink-0"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            {!caInspection ? (
              <p className="text-xs text-slate-500">{t("vault.chkLoading")}</p>
            ) : (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-slate-50 dark:bg-slate-950 p-4 rounded-xl border border-slate-200 dark:border-slate-800">
                  <div>
                    <span className="text-slate-500 block">{t("vault.serialNumber")}</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.serial}</code>
                      <CopyButton text={caInspection.leaf.serial} />
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-500 block">SHA-256 Thumbprint</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.sha256}</code>
                      <CopyButton text={caInspection.leaf.sha256} />
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-500 block">SHA-1 Thumbprint</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.sha1}</code>
                      <CopyButton text={caInspection.leaf.sha1} />
                    </div>
                  </div>
                  <div>
                    <span className="text-slate-500 block">SPKI SHA-256 Pin</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.spki_sha256_b64}</code>
                      <CopyButton text={caInspection.leaf.spki_sha256_b64} />
                    </div>
                  </div>
                </div>
                <CertChecksSection checks={caInspection.checks} />
                <CertDetailsSection data={caInspection} />
                <CertChainSection data={caInspection} />
                <CertPemViewer certPem={caInspection.cert_pem} chainPem={caInspection.chain_pem} />
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}
