import React, { useState } from "react";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { apiRequest, previewSlug, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { usePkiCtx } from "../PkiContext";
import { PasswordConfirmFields } from "../../../components/PasswordConfirmFields";
import { Field } from "../../../components/Field";
import { PkiHierarchy } from "./PkiHierarchy";

export const pkiInput = "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";
// Same rules as internal/api/validate.go (slugRe, countryRe).
export const slugPattern = "[a-z0-9][a-z0-9\\-]{1,62}";
export const countryPattern = "[A-Z]{2}";

/** Create an own root CA: only needed if AutoCert is the top-level authority of the PKI. */
export function PkiRootTab() {
  const { t } = useI18n();
  const { token, busy, setBusy, selectedTenantId, pushToast, loadTenantScopedData } = useApp();
  const { setRootBackupCard, setShowRootPass } = usePkiCtx();
  const [slug, setSlug] = useState("");
  const [cn, setCN] = useState("");
  const [org, setOrg] = useState("");
  const [orgUnit, setOrgUnit] = useState("");
  const [country, setCountry] = useState("");
  const [locality, setLocality] = useState("");
  const [years, setYears] = useState(15);
  const [alg, setAlg] = useState("ECDSA-P384");
  const [pass, setPass] = useState("");

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const created = await apiRequest<CAItem>("/api/v1/pki/root-ca", {
        method: "POST",
        body: {
          slug: previewSlug(slug || cn),
          common_name: cn,
          organization: org,
          org_unit: orgUnit.trim(),
          country: country.trim(),
          locality: locality.trim(),
          key_algorithm: alg,
          root_passphrase: pass,
          validity_years: Number(years) || 15,
        },
      });
      setRootBackupCard({
        id: created.id,
        slug: created.slug,
        commonName: created.common_name || cn,
        org,
        keyAlg: alg,
        passphrase: pass,
        certPem: created.cert_pem || "",
      });
      setShowRootPass(false);
      setSlug("");
      setCN("");
      setPass("");
      pushToast("ok", t("pki.rootCaCreatedSealed"));
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <p className="text-sm text-slate-600 dark:text-slate-300 max-w-3xl">{t("pki.rootPageIntro")}</p>
      <PkiHierarchy />
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-3xl">
        <h3 className="text-base font-bold mb-1">{t("pki.n1CreateOwnRoot")}</h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">{t("pki.lockedRootPassphraseArgon2id")}</p>
        <form onSubmit={handleCreate} className="space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t("pki.fieldCommonName")}>
              <input placeholder={t("pki.commonNameEG")} value={cn} onChange={(e) => setCN(e.target.value)} required maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.organizationO")}>
              <input placeholder={t("pki.organizationEGExample")} value={org} onChange={(e) => setOrg(e.target.value)} required maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldSlug")} hint={t("pki.fieldSlugHelp")}>
              <input placeholder={t("pki.slugOptionalEG")} value={slug} onChange={(e) => setSlug(e.target.value)} pattern={slugPattern} className={`${pkiInput} font-mono`} />
            </Field>
            <Field label={t("pki.fieldKeyAlgorithm")}>
              <select value={alg} onChange={(e) => setAlg(e.target.value)} className={pkiInput}>
                <option value="ECDSA-P384">ECDSA P-384</option>
                <option value="RSA-4096">RSA 4096</option>
                <option value="ECDSA-P256">ECDSA P-256</option>
                <option value="Ed25519">Ed25519</option>
              </select>
            </Field>
            <KeyAlgorithmHint alg={alg} ca />
            <Field label={t("pki.orgUnitOu")}>
              <input value={orgUnit} onChange={(e) => setOrgUnit(e.target.value)} maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldLocality")}>
              <input placeholder={t("pki.localityOptionalEG")} value={locality} onChange={(e) => setLocality(e.target.value)} maxLength={128} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldCountry")}>
              <input placeholder={t("pki.countryCh")} maxLength={2} pattern={countryPattern} value={country} onChange={(e) => setCountry(e.target.value.toUpperCase())} className={`${pkiInput} font-mono`} />
            </Field>
            <Field label={t("pki.validityYears", { min: 1, max: 30 })}>
              <input type="number" min={1} max={30} required value={years} onChange={(e) => setYears(Number(e.target.value))} className={pkiInput} />
            </Field>
          </div>
          {/* No <label> around both fields: PasswordConfirmFields labels them via aria-label. */}
          <div className="text-xs font-medium">
            <span className="block mb-1">{t("pki.rootOfflinePassphraseMin")}</span>
            <PasswordConfirmFields minLength={12} placeholder={t("pki.rootOfflinePassphraseMin")} value={pass} onChange={setPass} className={pkiInput} />
            <span className="block mt-1 font-normal text-[11px] text-slate-500 dark:text-slate-400">{t("pki.rootPassphraseHelp")}</span>
          </div>
          <button type="submit" disabled={busy} className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer">
            {t("pki.createRootCa")}
          </button>
        </form>
      </div>
    </>
  );
}
