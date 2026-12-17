import { formWidth } from "../../../components/ui/Section";
import { Button } from "../../../components/ui/Button";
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
      <div className={`${formWidth} p-6 rounded-xl bg-surface border border-line space-y-5`}>
        <div>
          <h3 className="text-lg font-bold">{t("vault.activateExternalSubCa")}</h3>
          <p className="text-xs text-ink-muted mt-0.5">{t("vault.howSignAutocertSub")}</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
          <div className="p-4 rounded-xl bg-accent-soft border border-accent-ink/30 space-y-2">
            <div className="font-bold text-accent-ink">1. XCA (Desktop GUI)</div>
            <ol className="list-decimal list-inside space-y-1 text-ink">
              <li>{t("vault.importCsrUnderCertificate")}</li>
              <li>{t("vault.rightClickSignTemplate")}</li>
              <li>{t("vault.exportCertificatePemCrt")}</li>
            </ol>
          </div>
          <div className="p-4 rounded-xl bg-ok/15 border border-ok/40 space-y-2">
            <div className="font-bold text-ok-ink">2. OpenSSL / Easy-RSA</div>
            <p className="text-ink-muted">{t("vault.signCsrCaCertificate")}</p>
            <code className="block p-2 rounded-lg bg-slate-950 text-emerald-300 font-mono text-[11px] break-all">
              easyrsa sign-req ca autocert-subca
            </code>
          </div>
          <div className="p-4 rounded-xl bg-warn/15 border border-warn/40 space-y-2">
            <div className="font-bold text-warn-ink">3. Microsoft AD CS</div>
            <p className="text-ink-muted">{t("vault.submitViaCertreq")}</p>
            <code className="block p-2 rounded-lg bg-slate-950 text-amber-200 font-mono text-[11px] break-all">
              certreq -submit -attrib &quot;CertificateTemplate:SubCA&quot; subca.csr subca.cer
            </code>
          </div>
        </div>

        {pendingCSRCAs.length === 0 ? (
          <p className="text-sm text-ink-muted">{t("vault.subCaCurrentlyAwaiting")}</p>
        ) : (
          <form onSubmit={handleActivateSubCA} className="space-y-4">
            <select
              value={actCAId}
              onChange={(e) => setActCAId(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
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
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-xs font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("vault.certificateChainInclRoot")}</label>
              <textarea
                rows={4}
                value={actChainPem}
                onChange={(e) => setActChainPem(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-xs font-mono"
              />
            </div>
            <Button
              variant="primary"
              size="md"
              type="submit"
              disabled={busy}
            >
              {t("vault.activateSubCaNow")}
            </Button>
          </form>
        )}
      </div>
    </>
  );
}
