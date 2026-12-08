import React, { useState } from "react";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { apiRequest, previewSlug, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { Field } from "../../../components/Field";
import { pkiInput, slugPattern, countryPattern } from "./PkiRootTab";
import { secretInputProps } from "../../../lib/noAutofill";

const splitCSV = (raw: string) =>
  raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

/** Issuing Sub-CA: von der eigenen Root-CA signiert oder als CSR für eine bestehende Root (AD CS, XCA, OpenSSL). */
export function PkiSubCaTab() {
  const { t } = useI18n();
  const { token, busy, setBusy, selectedTenantId, cas, pushToast, loadTenantScopedData, navigate } = useApp();
  const [parent, setParent] = useState("");
  const [pass, setPass] = useState("");
  const [slug, setSlug] = useState("");
  const [cn, setCN] = useState("");
  const [org, setOrg] = useState("");
  const [orgUnit, setOrgUnit] = useState("");
  const [country, setCountry] = useState("");
  const [alg, setAlg] = useState("ECDSA-P256");
  const [years, setYears] = useState(5);
  const [domains, setDomains] = useState("");
  const [customCRLs, setCustomCRLs] = useState("");
  const [generatedCSR, setGeneratedCSR] = useState("");

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<CAItem>("/api/v1/pki/sub-ca", {
        method: "POST",
        body: {
          root_ca_id: parent,
          root_passphrase: pass,
          slug: previewSlug(slug || cn),
          common_name: cn,
          organization: org.trim() || "AutoCert PKI",
          org_unit: orgUnit.trim(),
          country: country.trim(),
          key_algorithm: alg,
          validity_years: Number(years) || 5,
          permitted_domains: splitCSV(domains),
          custom_crl_urls: splitCSV(customCRLs),
        },
      });
      setPass("");
      setSlug("");
      setCN("");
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
      <p className="text-sm text-slate-600 dark:text-slate-300 max-w-3xl">{t("pki.subPageIntro")}</p>
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-3xl">
        <h3 className="text-base font-bold mb-1">{t("pki.n2DeriveIssuingSub")}</h3>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-4">{t("pki.selectInternalRootCa")}</p>
        <form onSubmit={handleCreate} className="space-y-3">
          <Field label={t("pki.fieldSigner")}>
            <select value={parent} onChange={(e) => setParent(e.target.value)} className={pkiInput}>
              <option value="">{t("pki.externalCsrXcaOpenssl")}</option>
              {rootCAs.map((r) => (
                <option key={r.id} value={r.id}>
                  {t("pki.internalRootCa")} {r.common_name} ({r.slug})
                </option>
              ))}
            </select>
          </Field>
          {rootCAs.length === 0 && (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              {t("pki.noRootYet")}{" "}
              <button type="button" onClick={() => navigate("pki", "root")} className="underline font-semibold cursor-pointer">
                {t("pki.tabRoot")}
              </button>
            </p>
          )}
          {parent && (
            <Field label={t("pki.passphraseSelectedRootCa")}>
              <input type="password" {...secretInputProps} value={pass} onChange={(e) => setPass(e.target.value)} required className={pkiInput} />
            </Field>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label={t("pki.fieldCommonName")}>
              <input placeholder={t("pki.subCaCommonName")} value={cn} onChange={(e) => setCN(e.target.value)} required maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldSlug")} hint={t("pki.fieldSlugHelp")}>
              <input placeholder={t("pki.subCaSlugE")} value={slug} onChange={(e) => setSlug(e.target.value)} pattern={slugPattern} className={`${pkiInput} font-mono`} />
            </Field>
            <Field label={t("pki.organizationO")}>
              <input placeholder={t("pki.organizationEGExample")} value={org} onChange={(e) => setOrg(e.target.value)} maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.orgUnitOu")}>
              <input value={orgUnit} onChange={(e) => setOrgUnit(e.target.value)} maxLength={64} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldCountry")}>
              <input placeholder={t("pki.countryCh")} maxLength={2} pattern={countryPattern} value={country} onChange={(e) => setCountry(e.target.value.toUpperCase())} className={`${pkiInput} font-mono`} />
            </Field>
            <Field label={t("pki.validityYears", { min: 1, max: 20 })} hint={t("pki.subValidityHelp")}>
              <input type="number" min={1} max={20} required value={years} onChange={(e) => setYears(Number(e.target.value))} className={pkiInput} />
            </Field>
            <Field label={t("pki.fieldKeyAlgorithm")}>
              <select value={alg} onChange={(e) => setAlg(e.target.value)} className={pkiInput}>
                <option value="ECDSA-P256">ECDSA P-256</option>
                <option value="ECDSA-P384">ECDSA P-384</option>
                <option value="RSA-4096">RSA 4096</option>
                <option value="RSA-2048">RSA 2048</option>
              </select>
            </Field>
            <KeyAlgorithmHint alg={alg} ca />
            <Field label={t("pki.fieldPermittedDomains")} hint={t("pki.fieldPermittedDomainsHelp")}>
              <input placeholder={t("pki.permittedDnsDomainsOptional")} value={domains} onChange={(e) => setDomains(e.target.value)} className={`${pkiInput} font-mono`} />
            </Field>
            <details className="text-xs">
              <summary className="cursor-pointer font-medium">{t("pki.customUrlsSummary")}</summary>
              <Field label={t("pki.fieldCustomCrl")} hint={t("pki.fieldCustomCrlHelp")}>
                <input value={customCRLs} onChange={(e) => setCustomCRLs(e.target.value)} className={`${pkiInput} font-mono`} />
              </Field>
            </details>
          </div>
          <button type="submit" disabled={busy} className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer">
            {parent ? t("pki.signActivateIssuingSub") : t("pki.generateSubCaCsr")}
          </button>
        </form>
        {generatedCSR && (
          <pre className="mt-3 p-3 rounded-xl bg-slate-950 text-xs text-emerald-300 overflow-x-auto">{generatedCSR}</pre>
        )}
      </div>
    </>
  );
}
