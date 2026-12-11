import React, { useEffect, useState } from "react";
import { FileKey2, Download, ShieldAlert, CheckCircle2, X } from "lucide-react";
import { apiRequest, asArray, type CertItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { useConfirm } from "../../components/ConfirmDialog";
import { useCan } from "../../lib/permissions";
import { Props, triggerDownloadFromBase64, useVaultState } from "./useVaultState";
import { VaultCertificatesTab } from "./tabs/VaultCertificatesTab";
import { VaultContext } from "./VaultContext";
import { CertMetaForm } from "./CertMetaForm";
import { CertRenewForm } from "./CertRenewForm";
import { CertInspectPanel } from "./CertInspectPanel";
import { secretInputProps } from "../../lib/noAutofill";

export default function VaultAndCrlView(props: Props) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const state = useVaultState(props);
  const {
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
  } = state;
  const { subTab, navigate, targets } = useApp();
  // The detail view follows the address #/vault/<id>: direct links and the back button work.
  useEffect(() => {
    if (!props.certs.some((c) => c.id === subTab)) {
      setSelectedCert(null);
      return;
    }
    let live = true;
    apiRequest<CertItem>(`/api/v1/certificates/${subTab}`)
      .then((d) => {
        if (live) {
          setSelectedCert(d);
          setPfxExportPass("");
        }
      })
      .catch((err) => pushToast("err", (err as Error).message));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps -- setters are stable, pushToast is not necessarily
  }, [subTab, props.certs]);
  const closeDetail = () => navigate("vault");
  const [revokeReason, setRevokeReason] = useState(1);
  const [legacyPfx, setLegacyPfx] = useState(false);
  const [impMode, setImpMode] = useState<"pfx" | "pem">("pfx");
  const [impName, setImpName] = useState("");
  const [impPfxB64, setImpPfxB64] = useState("");
  const [impPfxPass, setImpPfxPass] = useState("");
  const [impCertPem, setImpCertPem] = useState("");
  const [impChainPem, setImpChainPem] = useState("");
  const [impKeyPem, setImpKeyPem] = useState("");
  async function handleExport(format: "pem_cert" | "pem_fullchain" | "pem_bundle" | "pfx") {
    if (!selectedCert) return;
    if (format === "pfx" || format === "pem_bundle") {
      const decision = await confirm({
        title: t("vault.exportPrivateKey"),
        message: t("vault.privateKeyLeavesVault", {
          common_name: selectedCert.common_name,
        }),
        confirmLabel: t("vault.export"),
        danger: false,
      });
      if (!decision.ok) return;
    }
    setBusy(true);
    try {
      const out = await apiRequest<{
        filename: string;
        mime: string;
        data_b64: string;
      }>(`/api/v1/certificates/${selectedCert.id}/export`, {
        method: "POST",
        body: { format, pfx_password: pfxExportPass, legacy_pfx: legacyPfx },
      });
      triggerDownloadFromBase64(out.filename, out.mime, out.data_b64);
      pushToast(
        "ok",
        format === "pfx" || format === "pem_bundle"
          ? t("vault.fileDownloadedAudited", { filename: out.filename })
          : t("vault.certDownloaded", { filename: out.filename }),
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleRevokeSelected() {
    if (!selectedCert) return;
    const msgKey =
      selectedCert.source_type === "public_acme"
        ? "vault.reasonRevokedPublicCa"
        : selectedCert.source_type === "imported"
          ? "vault.reasonRevokedLocalOnly"
          : "vault.reasonRevokedIrreversiblyCrl";
    const decision = await confirm({
      title: t("common.revokeCertificate"),
      message: t(msgKey, {
        common_name: selectedCert.common_name,
        revokeReason,
      }),
      confirmLabel: t("common.revoke"),
      requireText: selectedCert.common_name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/certificates/${selectedCert.id}/revoke`, {
        method: "POST",
        body: { reason: revokeReason },
      });
      const okKey =
        selectedCert.source_type === "public_acme"
          ? "vault.certificateRevokedPublic"
          : selectedCert.source_type === "imported"
            ? "vault.certificateRevokedLocal"
            : "vault.certificateRevokedRevocationLists";
      pushToast("ok", t(okKey));
      closeDetail();
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function handlePFXFileSelect(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || "");
      const idx = res.indexOf(",");
      setImpPfxB64(idx >= 0 ? res.slice(idx + 1) : res);
      if (!impName) setImpName(file.name.replace(/\.(pfx|p12)$/i, ""));
    };
    reader.readAsDataURL(file);
  }
  async function handleImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/certificates/import", {
        method: "POST",
        body:
          impMode === "pfx"
            ? { name: impName, pfx_base64: impPfxB64, pfx_password: impPfxPass }
            : {
                name: impName,
                cert_pem: impCertPem,
                chain_pem: impChainPem,
                key_pem: impKeyPem,
              },
      });
      setShowImport(false);
      setImpName("");
      setImpPfxB64("");
      setImpPfxPass("");
      setImpCertPem("");
      setImpChainPem("");
      setImpKeyPem("");
      pushToast("ok", t("vault.certificateImportedVaultSuccessfully"));
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <VaultContext.Provider value={state}>
      <div className="space-y-6">
        {/* Header & Sub-Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
              <FileKey2 className="w-6 h-6 text-sky-500" /> {t("vault.certificatesTitle")}
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">{t("vault.centralManagementPublicInternal")}</p>
          </div>
        </div>

        <VaultCertificatesTab />

        {/* ==================== MODAL: CERT DETAILS & .PFX EXPORT ==================== */}
        {selectedCert && (
          <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
            <div className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-5 max-h-[90vh] overflow-y-auto">
              <div className="flex items-start justify-between">
                <div>
                  <h3 className="text-lg font-bold">{selectedCert.name}</h3>
                  <p className="text-xs font-mono text-sky-600 dark:text-sky-400">{selectedCert.common_name}</p>
                </div>
                <button
                  onClick={closeDetail}
                  aria-label={t("vault.closeDetails")}
                  className="p-1.5 rounded-lg hover:bg-slate-800 cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <CertInspectPanel certId={selectedCert.id} />

              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold">{t("vault.deployedTo")}</h4>
                  {can("deploy_target") && (
                    <button
                      type="button"
                      onClick={() => navigate("targets", "targets/new/" + selectedCert.id)}
                      className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
                    >
                      {t("vault.deployToTarget")}
                    </button>
                  )}
                </div>
                {targets.some((tg) => tg.assigned_cert_id === selectedCert.id) ? (
                  <ul className="text-xs divide-y divide-slate-200 dark:divide-slate-800 rounded-xl border border-slate-200 dark:border-slate-800">
                    {targets
                      .filter((tg) => tg.assigned_cert_id === selectedCert.id)
                      .map((tg) => (
                        <li key={tg.id} className="px-3 py-2 flex flex-wrap justify-between gap-2">
                          <button
                            type="button"
                            onClick={() => navigate("targets")}
                            className="font-medium text-sky-600 dark:text-sky-400 hover:underline cursor-pointer"
                          >
                            {tg.name}
                          </button>
                          <span className="min-w-0 break-words text-slate-500">
                            {tg.last_deploy_status || t("vault.notDeployedYet")}
                          </span>
                        </li>
                      ))}
                  </ul>
                ) : (
                  <p className="text-xs text-slate-500">{t("vault.notAssignedToTarget")}</p>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs bg-slate-50 dark:bg-slate-950 p-4 rounded-xl border border-slate-200 dark:border-slate-800">
                <div>
                  <span className="text-slate-500 block">{t("vault.serialNumber")}</span>
                  <code className="break-all">{selectedCert.serial_number}</code>
                </div>
                <div>
                  <span className="text-slate-500 block">SHA-256 Thumbprint</span>
                  <code className="break-all">{selectedCert.thumbprint_sha256}</code>
                </div>
                <div>
                  <span className="text-slate-500 block">{t("vault.sanDnsEntries")}</span>
                  <code>{asArray(selectedCert.san_dns).join(", ") || selectedCert.common_name}</code>
                </div>
                <div>
                  <span className="text-slate-500 block">{t("vault.privateKeyVault")}</span>
                  <strong className="text-emerald-600 dark:text-emerald-400">
                    {selectedCert.has_private_key ? t("vault.privateKeyAvailable") : t("vault.privateKeyExternal")}
                  </strong>
                </div>
              </div>

              <CertMetaForm key={selectedCert.id} cert={selectedCert} onSaved={setSelectedCert} />

              <CertRenewForm key={`renew-${selectedCert.id}`} cert={selectedCert} />

              {/* Public PEM Downloads */}
              <div className="flex flex-wrap gap-2.5">
                <button
                  onClick={() => handleExport("pem_cert")}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-xs font-semibold cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" /> {t("vault.certificateCrtPem")}
                </button>
                <button
                  onClick={() => handleExport("pem_fullchain")}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-xs font-semibold cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" /> FullChain (.pem)
                </button>
              </div>

              {/* Audited Private Key / PKCS#12 (.pfx) Export */}
              {selectedCert.has_private_key && can("export_key") && (
                <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 space-y-3">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                    <ShieldAlert className="w-4 h-4 text-amber-600 dark:text-amber-400" />
                    {t("vault.auditedPkcs12Pfx")}
                  </div>
                  <div className="flex flex-wrap gap-2.5">
                    <input
                      type="password"
                      {...secretInputProps}
                      minLength={12}
                      value={pfxExportPass}
                      onChange={(e) => setPfxExportPass(e.target.value)}
                      placeholder={t("vault.pfxProtectionPasswordMin")}
                      className="flex-1 min-w-[200px] px-3 py-2 rounded-xl bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs"
                    />
                    <button
                      onClick={() => handleExport("pfx")}
                      disabled={busy || pfxExportPass.length < 12}
                      className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
                    >
                      {t("vault.downloadPfx")}
                    </button>
                    <button
                      onClick={() => handleExport("pem_bundle")}
                      disabled={busy}
                      className="px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
                    >
                      PEM + Key Bundle
                    </button>
                  </div>
                  <label className="inline-flex items-center gap-2 text-[11px] text-slate-600 dark:text-slate-300 cursor-pointer">
                    <input type="checkbox" checked={legacyPfx} onChange={(e) => setLegacyPfx(e.target.checked)} className="rounded" />
                    <span>{t("vault.pfxLegacyOption")}</span>
                  </label>
                </div>
              )}

              {/* Revocation */}
              {selectedCert.status !== "revoked" && can("revoke_cert") && (
                <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <select
                    value={revokeReason}
                    onChange={(e) => setRevokeReason(Number(e.target.value))}
                    className="px-3 py-1.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs"
                  >
                    <option value={0}>{t("vault.reasonUnspecified0")}</option>
                    <option value={1}>{t("vault.reasonKeyCompromise1")}</option>
                    <option value={4}>{t("vault.reasonSuperseded4")}</option>
                    <option value={5}>{t("vault.reasonCessationOperation5")}</option>
                  </select>
                  <button
                    onClick={handleRevokeSelected}
                    disabled={busy}
                    className="px-4 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold cursor-pointer"
                  >
                    {t("vault.revokeCertificateNow")}
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* ==================== MODAL: IMPORT CERTIFICATE ==================== */}
        {showImport && (
          <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
            <div className="w-full max-w-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-2xl shadow-2xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h3 className="text-lg font-bold flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5 text-sky-500" /> {t("vault.importExistingCertificate")}
                </h3>
                <button
                  onClick={() => setShowImport(false)}
                  className="p-1.5 rounded-lg hover:bg-slate-800 cursor-pointer"
                >
                  <X className="w-5 h-5" />
                </button>
              </div>

              <div className="inline-flex p-1 rounded-xl bg-slate-200 dark:bg-slate-950">
                <button
                  type="button"
                  onClick={() => setImpMode("pfx")}
                  className={`px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer ${
                    impMode === "pfx" ? "bg-sky-600 text-white" : ""
                  }`}
                >
                  {t("vault.pkcs12PfxP12")}
                </button>
                <button
                  type="button"
                  onClick={() => setImpMode("pem")}
                  className={`px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer ${
                    impMode === "pem" ? "bg-sky-600 text-white" : ""
                  }`}
                >
                  {t("vault.pemTextCertKey")}
                </button>
              </div>

              <form onSubmit={handleImportSubmit} className="space-y-3">
                <input
                  value={impName}
                  onChange={(e) => setImpName(e.target.value)}
                  required
                  placeholder={t("vault.nameVaultEG")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />

                {impMode === "pfx" ? (
                  <>
                    <input
                      type="file"
                      accept=".pfx,.p12"
                      onChange={handlePFXFileSelect}
                      required
                      className="w-full text-xs file:mr-3 file:px-3 file:py-1.5 file:rounded-lg file:border-0 file:bg-sky-600 file:text-white file:font-semibold"
                    />
                    <input
                      type="password"
                      {...secretInputProps}
                      value={impPfxPass}
                      onChange={(e) => setImpPfxPass(e.target.value)}
                      placeholder={t("vault.pfxPasswordDecryption")}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                    />
                  </>
                ) : (
                  <>
                    <textarea
                      rows={3}
                      value={impCertPem}
                      onChange={(e) => setImpCertPem(e.target.value)}
                      required
                      placeholder="-----BEGIN CERTIFICATE----- ..."
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                    />
                    <textarea
                      rows={2}
                      value={impChainPem}
                      onChange={(e) => setImpChainPem(e.target.value)}
                      placeholder={t("vault.intermediateChainPemOptional")}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                    />
                    <textarea
                      rows={3}
                      value={impKeyPem}
                      onChange={(e) => setImpKeyPem(e.target.value)}
                      placeholder={t("vault.beginPrivateKeyOptional")}
                      className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
                    />
                  </>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
                >
                  {t("vault.importCertificateNow")}
                </button>
              </form>
            </div>
          </div>
        )}
      </div>
    </VaultContext.Provider>
  );
}
