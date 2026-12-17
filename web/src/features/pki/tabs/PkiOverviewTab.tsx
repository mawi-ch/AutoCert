import React, { useState } from "react";
import { Award, SlidersHorizontal } from "lucide-react";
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
import { Button } from "../../../components/ui/Button";
import { SidePanel } from "../../../components/ui/SidePanel";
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
      return "bg-accent-soft text-accent-ink";
    case "revoked":
      return "bg-rose-500/15 text-rose-600 dark:text-rose-400";
    default:
      return "bg-raised text-ink-faint";
  }
}

export function PkiOverviewTab() {
  const { t, lang } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { token, busy, setBusy, selectedTenantId, cas, certs, pushToast, loadTenantScopedData, navigate, sysSettings, subTab } = useApp();
  // #/pki/overview/issue (e.g. "all options" in the guided flow) opens the full issue form.
  const showIssue = subTab === "overview/issue";
  const closeIssue = () => navigate("pki", "overview");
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
      <section className="rounded-xl border border-line bg-surface min-w-0">
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 min-h-14 border-b border-line">
          <h3 className="text-sm font-semibold">
            {t("pki.existingCasRevocationEndpoints")} <span className="ml-1 text-ink-faint font-normal tabular-nums">{cas.length}</span>
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="ghost" size="sm" onClick={() => navigate("vault", "internal_ca")}>
              {t("pki.issuedCertificatesCount", { count: certs.filter((c) => (c.source_type || "internal_ca") === "internal_ca").length })}
            </Button>
            {can("issue_cert") && (
              <>
                <Button size="sm" onClick={() => navigate("pki", "overview/issue")}>
                  <SlidersHorizontal className="w-3.5 h-3.5" aria-hidden="true" /> {t("pki.issueAdvanced")}
                </Button>
                <Button variant="primary" size="sm" onClick={() => navigate("vault", "new/internal")}>
                  <Award className="w-3.5 h-3.5" aria-hidden="true" /> {t("vault.newInternal")}
                </Button>
              </>
            )}
          </div>
        </div>
        <div className="p-5">
        {cas.length === 0 ? (
          <p className="text-sm text-ink-faint">{t("pki.caCreatedTenantYet")}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-ink-faint border-b border-line">
                  <th className="py-2">{t("pki.nameSlug")}</th>
                  <th className="py-2">{t("pki.type")}</th>
                  <th className="py-2">{t("common.status")}</th>
                  <th className="py-2">{t("pki.crlOcspEndpoints")}</th>
                  <th className="py-2">{t("pki.publicDownloadGpoIntune")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {cas.map((ca) => (
                  <tr key={ca.id}>
                    <td className="py-3 font-medium">
                      <div>
                        {ca.common_name} <code className="text-xs text-accent-ink ml-1">({ca.slug})</code>
                      </div>
                      <div className="text-[11px] text-ink-muted font-normal flex flex-wrap gap-2 mt-0.5">
                        <span className="font-mono">{ca.key_algorithm}</span>
                        {ca.not_after && <span>{t("pki.caValidUntil", { date: fmtDate(ca.not_after) })}</span>}
                        {ca.purpose && ca.purpose !== "general" && (
                          <span className="px-1.5 py-0.2 rounded bg-accent-soft text-accent-ink">{purposeLabel(ca.purpose)}</span>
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
                    <td className="py-3 text-xs font-mono text-ink-faint min-w-0">
                      <CaCrlUrls ca={ca} crlBase={crlBase} />
                    </td>
                    <td className="py-3">
                      <div className="flex flex-wrap gap-1.5">
                        {ca.cert_pem && (
                          <>
                            <button
                              type="button"
                              onClick={() => downloadPEMFile(`${ca.slug}.crt`, ca.cert_pem || "")}
                              className="px-2.5 py-1 rounded-lg bg-accent hover:bg-accent-hover text-white text-[11px] font-semibold cursor-pointer"
                            >
                              {t("pki.publicCrt")}
                            </button>
                            <button
                              type="button"
                              onClick={() => void openCAInspect(ca)}
                              className="px-2.5 py-1 rounded-lg bg-surface border border-line-strong hover:bg-raised text-[11px] font-semibold cursor-pointer"
                            >
                              {t("pki.inspectCaButton")}
                            </button>
                          </>
                        )}
                        {ca.chain_pem && ca.ca_type !== "root" && (
                          <button
                            type="button"
                            onClick={() => downloadPEMFile(`${ca.slug}-chain.pem`, ca.chain_pem || "")}
                            className="px-2.5 py-1 rounded-lg bg-surface border border-line-strong hover:bg-raised text-[11px] font-semibold cursor-pointer"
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
                              className="px-2.5 py-1 rounded-lg bg-surface border border-line-strong hover:bg-raised text-[11px] font-semibold cursor-pointer"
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
                className={`px-3.5 py-1.5 rounded-lg text-white text-xs font-semibold cursor-pointer ${caAction.kind === "revoke_sub" ? "bg-rose-600 hover:bg-rose-500" : "bg-accent hover:bg-accent-hover"}`}
              >
                {t("pki.caActionSubmit")}
              </button>
              <button type="button" onClick={() => setCaAction(null)} className="px-3.5 py-1.5 rounded-lg bg-raised text-xs font-semibold cursor-pointer">
                {t("pki.crlUrlsCancel")}
              </button>
            </div>
          </form>
        )}
        <details className="mt-4 rounded-xl border border-accent-ink/30 bg-accent-soft p-3.5 text-xs">
          <summary className="font-semibold text-accent-ink cursor-pointer select-none">
            {t("pki.distributingPublicCaCertificates")}
          </summary>
          <div className="mt-2.5 grid grid-cols-1 md:grid-cols-3 gap-3 text-ink">
            <div className="p-2.5 rounded-lg bg-inset border border-line">
              <div className="font-bold mb-1">Windows AD (GPO)</div>
              <p>{t("pki.computerConfigurationPoliciesWindows")}</p>
            </div>
            <div className="p-2.5 rounded-lg bg-inset border border-line">
              <div className="font-bold mb-1">Microsoft Intune</div>
              <p>{t("pki.devicesConfigurationCreateProfile")}</p>
            </div>
            <div className="p-2.5 rounded-lg bg-inset border border-line">
              <div className="font-bold mb-1">Linux / macOS / Appliances</div>
              <p>{t("pki.linuxCopyCrtUsr")}</p>
            </div>
          </div>
        </details>
        </div>
      </section>
      {showIssue && (
      <SidePanel title={t("pki.issueInternalCertificate")} onClose={closeIssue}>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <p className="text-sm text-ink-muted min-w-0 flex-1">{t("pki.issueAdvancedHint")}</p>
          <div className="inline-flex rounded-xl bg-inset p-1 text-xs">
            <button
              type="button"
              onClick={() => setIssuanceMode("generate")}
              className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${issuanceMode === "generate" ? "bg-surface shadow-sm" : "text-ink-faint"}`}
            >
              {t("pki.issuanceModeGenerate")}
            </button>
            <button
              type="button"
              onClick={() => setIssuanceMode("csr")}
              className={`px-2.5 py-1 rounded-lg font-medium cursor-pointer ${issuanceMode === "csr" ? "bg-surface shadow-sm" : "text-ink-faint"}`}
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
            {certProfile === "code_signing" && <p className="sm:col-span-2 text-[11px] text-ink-muted">{t("pki.codeSigningHint")}</p>}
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
                  <label className="inline-flex items-center gap-2 text-xs text-accent-ink cursor-pointer">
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
          <details className="rounded-xl border border-line px-3 py-2 bg-inset">
            <summary className="text-xs font-semibold text-ink-muted cursor-pointer select-none">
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
            className="w-full py-2 rounded-lg bg-accent hover:bg-accent-hover disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
          >
            {t("pki.issueCertificateNow")}
          </button>
        </form>
      </SidePanel>
      )}

      {inspectCA && (
        <SidePanel
          title={inspectCA.common_name}
          onClose={() => {
            setInspectCA(null);
            setCaInspection(null);
          }}
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono text-ink-muted">{inspectCA.slug}</span>
              {caInspection && <PqcBadge readiness={caInspection.pqc_readiness} />}
            </div>
            {!caInspection ? (
              <p className="text-xs text-ink-faint">{t("vault.chkLoading")}</p>
            ) : (
              <div className="space-y-4">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-inset p-4 rounded-xl border border-line">
                  <div>
                    <span className="text-ink-faint block">{t("vault.serialNumber")}</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.serial}</code>
                      <CopyButton text={caInspection.leaf.serial} />
                    </div>
                  </div>
                  <div>
                    <span className="text-ink-faint block">SHA-256 Thumbprint</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.sha256}</code>
                      <CopyButton text={caInspection.leaf.sha256} />
                    </div>
                  </div>
                  <div>
                    <span className="text-ink-faint block">SHA-1 Thumbprint</span>
                    <div className="flex items-center gap-1.5">
                      <code className="break-all text-[11px]">{caInspection.leaf.sha1}</code>
                      <CopyButton text={caInspection.leaf.sha1} />
                    </div>
                  </div>
                  <div>
                    <span className="text-ink-faint block">SPKI SHA-256 Pin</span>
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
        </SidePanel>
      )}
    </>
  );
}
