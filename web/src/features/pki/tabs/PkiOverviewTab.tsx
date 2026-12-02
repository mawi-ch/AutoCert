import React, { useState } from "react";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { revokeReasonOptions } from "../revocationReasons";
import { apiRequest } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { usePkiCtx } from "../PkiContext";

export function PkiOverviewTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { token, busy, setBusy, selectedTenantId, cas, certs, pushToast, loadTenantScopedData } = useApp();
  const { certSubCA, setCertSubCA, subCAs } = usePkiCtx();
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
  function downloadPEMFile(filename: string, content: string) {
    const blob = new Blob([content], { type: "application/x-x509-ca-cert" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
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
                          c.status === "revoked" ? "bg-rose-500/15 text-rose-400" : "bg-emerald-500/15 text-emerald-400"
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
    </>
  );
}
