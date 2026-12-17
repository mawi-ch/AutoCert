import React, { useEffect, useState } from "react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { useApp } from "../../../app/AppContext";
import { usePublicAcmeCtx } from "../PublicAcmeContext";
import { DnsCheckPanel } from "../DnsCheckPanel";
import { AcmeJobHistory, AcmeJobSteps, useAcmeJob, type AcmeJob } from "../AcmeJobLog";
import { Button } from "../../../components/ui/Button";
import { Section } from "../../../components/ui/Section";
import { fieldInput } from "../../../components/ui/Steps";

export function OrderCertificateTab() {
  const { t } = useI18n();
  const { onChanged, pushToast, busy, setBusy, providers, accounts, ordAccId, setOrdAccId, ordDnsId, setOrdDnsId } =
    usePublicAcmeCtx();
  const { navigate } = useApp();
  const [issued, setIssued] = useState("");
  const [issuedId, setIssuedId] = useState("");
  // Public Cert Order Form
  const [ordName, setOrdName] = useState("");
  const [ordCN, setOrdCN] = useState("");
  const [ordSANs, setOrdSANs] = useState("");
  const [ordKeyAlg, setOrdKeyAlg] = useState("ECDSA-P256");
  const [ordProfile, setOrdProfile] = useState("");
  const [profilesMap, setProfilesMap] = useState<Record<string, string>>({});
  const [jobId, setJobId] = useState<string | null>(null);
  const [historyKey, setHistoryKey] = useState(0);

  useEffect(() => {
    if (!ordAccId) {
      setProfilesMap({});
      setOrdProfile("");
      return;
    }
    let live = true;
    setOrdProfile("");
    apiRequest<{ profiles: Record<string, string> }>(`/api/v1/acme/accounts/${ordAccId}/profiles`)
      .then((res) => {
        if (live) setProfilesMap(res.profiles ?? {});
      })
      .catch(() => {
        if (live) setProfilesMap({});
      });
    return () => {
      live = false;
    };
  }, [ordAccId]);
  // The order runs in the background; the history is shown live, and even a reload does not abort it.
  const job = useAcmeJob(jobId, (j: AcmeJob) => {
    setHistoryKey((k) => k + 1);
    if (j.status === "ok") {
      setIssued(j.subject);
      setIssuedId(j.cert_id ?? "");
      setOrdName("");
      setOrdCN("");
      setOrdSANs("");
      pushToast("ok", t("publicAcme.publicCertificateIssuedSuccessfully"));
      onChanged();
    } else {
      pushToast("err", j.error ?? t("publicAcme.jobFailed"));
    }
  });
  async function handleOrderPublicCert(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setIssued("");
    try {
      const sans = ordSANs
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const r = await apiRequest<{ job_id: string }>("/api/v1/certificates/public", {
        method: "POST",
        body: {
          name: ordName,
          common_name: ordCN,
          san_dns: sans,
          key_algorithm: ordKeyAlg,
          acme_profile: ordProfile,
          acme_account_id: ordAccId,
          dns_provider_id: ordDnsId,
        },
      });
      setJobId(r.job_id);
      setHistoryKey((k) => k + 1);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const running = busy || job?.status === "running";
  return (
    <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)] gap-4 items-start">
      <Section
        title={t("publicAcme.requestPublicFqdnWildcard")}
        hint={
          <>
            {t("publicAcme.automaticallySets")} <code>_acme-challenge</code> {t("publicAcme.txtRecordSelectedDns")}
          </>
        }
      >

        {issued && (
          <div
            role="status"
            className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-sm flex flex-wrap items-center justify-between gap-3"
          >
            <span className="min-w-0 break-words">{t("publicAcme.issuedNextStep", { cn: issued })}</span>
            <Button variant="primary" size="sm" className="shrink-0" onClick={() => navigate("targets", issuedId ? "targets/new/" + issuedId : undefined)}>
              {t("publicAcme.deployNow")}
            </Button>
          </div>
        )}

        {accounts.length === 0 || providers.length === 0 ? (
          <div className="p-4 rounded-xl bg-amber-500/5 border border-amber-500/30 text-xs text-ink leading-relaxed">
            {t("publicAcme.orderPrereq")}
            <div className="mt-3 flex flex-wrap gap-2">
              {accounts.length === 0 && (
                <button
                  type="button"
                  onClick={() => navigate("public_acme", "accounts")}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
                >
                  {t("publicAcme.publicCasAccounts")}
                </button>
              )}
              {providers.length === 0 && (
                <button
                  type="button"
                  onClick={() => navigate("public_acme", "dns")}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
                >
                  {t("publicAcme.dns01ProvidersTemplates")}
                </button>
              )}
            </div>
          </div>
        ) : (
          <form onSubmit={handleOrderPublicCert} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">{t("publicAcme.publicCaAccount")}</label>
                <select
                  value={ordAccId}
                  onChange={(e) => setOrdAccId(e.target.value)}
                  required
                  className={fieldInput}
                >
                  {accounts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{t("publicAcme.dns01ApiProvider")}</label>
                <select
                  value={ordDnsId}
                  onChange={(e) => setOrdDnsId(e.target.value)}
                  required
                  className={fieldInput}
                >
                  {providers.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.provider_code})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium mb-1">{t("publicAcme.internalName")}</label>
                <input
                  value={ordName}
                  onChange={(e) => setOrdName(e.target.value)}
                  required
                  placeholder={t("publicAcme.eGWildcardCompany")}
                  className={fieldInput}
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{t("publicAcme.keyAlgorithm")}</label>
                <select
                  value={ordKeyAlg}
                  onChange={(e) => setOrdKeyAlg(e.target.value)}
                  className={fieldInput}
                >
                  <option value="ECDSA-P256">{t("publicAcme.ecdsaP256Modern")}</option>
                  <option value="ECDSA-P384">ECDSA P-384</option>
                  <option value="RSA-4096">{t("publicAcme.rsa4096MaximumCompatibility")}</option>
                </select>
                <KeyAlgorithmHint alg={ordKeyAlg} />
              </div>
            </div>

            {Object.keys(profilesMap).length > 0 && (
              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("publicAcme.acmeProfileLabel")} <span className="text-ink-faint">{t("publicAcme.optional")}</span>
                </label>
                <select
                  value={ordProfile}
                  onChange={(e) => setOrdProfile(e.target.value)}
                  className={fieldInput}
                >
                  <option value="">{t("publicAcme.acmeProfileDefault")}</option>
                  {Object.entries(profilesMap).map(([k, desc]) => (
                    <option key={k} value={k}>
                      {k}{desc ? ` — ${desc}` : ""}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label className="block text-xs font-medium mb-1">
                {t("publicAcme.mainDomainWildcardCommon")} <code>*.firma.ch</code> {t("publicAcme.or")}{" "}
                <code>mail.firma.ch</code>) *
              </label>
              <input
                value={ordCN}
                onChange={(e) => setOrdCN(e.target.value)}
                required
                placeholder={t("publicAcme.orderCnPlaceholder")}
                className={fieldInput}
              />
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">
                {t("publicAcme.additionalSanDomains")}{" "}
                <span className="text-ink-faint">{t("publicAcme.optionalCommaSeparatedE")}</span>
              </label>
              <input
                value={ordSANs}
                onChange={(e) => setOrdSANs(e.target.value)}
                placeholder={t("publicAcme.orderSanPlaceholder")}
                className={fieldInput}
              />
            </div>

            <DnsCheckPanel
              accountId={ordAccId}
              domains={[ordCN, ...ordSANs.split(",")]
                .map((s) => s.trim())
                .filter((s, i, all) => s && all.indexOf(s) === i)}
            />

            <div className="flex justify-end">
              <Button variant="primary" type="submit" disabled={running}>
                {running ? t("publicAcme.runningAcmeDns01") : t("publicAcme.obtainCertificateNowVia")}
              </Button>
            </div>
          </form>
        )}

        {job && (
          <div className="p-4 rounded-xl border border-line bg-inset space-y-2">
            <h4 className="text-sm font-semibold break-all">{t("publicAcme.jobLogTitle", { subject: job.subject })}</h4>
            <AcmeJobSteps job={job} />
          </div>
        )}
      </Section>

      <div className="rounded-xl bg-surface border border-line px-5 py-4 min-w-0">
        <AcmeJobHistory kind="order" refreshKey={historyKey} />
      </div>
    </div>
  );
}
