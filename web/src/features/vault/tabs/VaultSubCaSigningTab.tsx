import React, { useState } from "react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useVaultCtx } from "../VaultContext";

export function VaultSubCaSigningTab() {
  const { t } = useI18n();
  const { onChanged, pushToast, busy, setBusy, actCAId, setActCAId, pendingCSRCAs } = useVaultCtx();
  const [actCertPem, setActCertPem] = useState("");
  const [actChainPem, setActChainPem] = useState("");
  async function handleActivateSubCA(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest(`/api/v1/pki/cas/${actCAId}/activate`, {
        method: "POST",
        body: { cert_pem: actCertPem, chain_pem: actChainPem },
      });
      setActCertPem("");
      setActChainPem("");
      pushToast("ok", t("vault.externalAdCsRoot"));
      onChanged();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="max-w-5xl p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5">
        <div>
          <h3 className="text-lg font-bold">{t("vault.activateExternalSubCa")}</h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t("vault.howSignAutocertSub")}</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="p-4 rounded-xl bg-sky-50/70 dark:bg-sky-950/30 border border-sky-200 dark:border-sky-800 space-y-2">
            <div className="font-bold text-sky-800 dark:text-sky-200">1. XCA (Desktop GUI)</div>
            <ol className="list-decimal list-inside space-y-1 text-slate-700 dark:text-slate-300">
              <li>{t("vault.importCsrUnderCertificate")}</li>
              <li>{t("vault.rightClickSignTemplate")}</li>
              <li>{t("vault.exportCertificatePemCrt")}</li>
            </ol>
          </div>
          <div className="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800 space-y-2">
            <div className="font-bold text-emerald-800 dark:text-emerald-200">2. OpenSSL / Easy-RSA</div>
            <p className="text-slate-600 dark:text-slate-300">{t("vault.signCsrCaCertificate")}</p>
            <code className="block p-2 rounded-lg bg-slate-950 text-emerald-300 font-mono text-[11px] break-all">
              easyrsa sign-req ca autocert-subca
            </code>
          </div>
          <div className="p-4 rounded-xl bg-amber-50/70 dark:bg-amber-950/20 border border-amber-200 dark:border-amber-800 space-y-2">
            <div className="font-bold text-amber-900 dark:text-amber-200">3. Microsoft AD CS</div>
            <p className="text-slate-600 dark:text-slate-300">{t("vault.submitViaCertreq")}</p>
            <code className="block p-2 rounded-lg bg-slate-950 text-amber-200 font-mono text-[11px] break-all">
              certreq -submit -attrib &quot;CertificateTemplate:SubCA&quot; subca.csr subca.cer
            </code>
          </div>
        </div>

        {pendingCSRCAs.length === 0 ? (
          <p className="text-sm text-slate-600 dark:text-slate-400">{t("vault.subCaCurrentlyAwaiting")}</p>
        ) : (
          <form onSubmit={handleActivateSubCA} className="space-y-4">
            <select
              value={actCAId}
              onChange={(e) => setActCAId(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            >
              {pendingCSRCAs.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.common_name} ({c.slug})
                </option>
              ))}
            </select>
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("vault.issuedSubCaCertificate")} <code>-----BEGIN CERTIFICATE-----</code>) *
              </label>
              <textarea
                rows={5}
                value={actCertPem}
                onChange={(e) => setActCertPem(e.target.value)}
                required
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("vault.certificateChainInclRoot")}</label>
              <textarea
                rows={4}
                value={actChainPem}
                onChange={(e) => setActChainPem(e.target.value)}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="px-5 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("vault.activateSubCaNow")}
            </button>
          </form>
        )}
      </div>
    </>
  );
}
