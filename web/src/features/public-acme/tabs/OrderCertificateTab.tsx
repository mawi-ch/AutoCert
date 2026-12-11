import React, { useEffect, useState } from "react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { KeyAlgorithmHint } from "../../../components/KeyAlgorithmHint";
import { useApp } from "../../../app/AppContext";
import { usePublicAcmeCtx } from "../PublicAcmeContext";
import { DnsCheckPanel } from "../DnsCheckPanel";
import { AcmeJobHistory, AcmeJobSteps, useAcmeJob, type AcmeJob } from "../AcmeJobLog";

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
    <>
      <div className="max-w-3xl p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
        <div>
          <h3 className="text-lg font-bold">{t("publicAcme.requestPublicFqdnWildcard")}</h3>
          <p className="text-xs text-slate-400 mt-1">
            {t("publicAcme.automaticallySets")} <code>_acme-challenge</code> {t("publicAcme.txtRecordSelectedDns")}
          </p>
        </div>

        {issued && (
          <div
            role="status"
            className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-sm flex flex-wrap items-center justify-between gap-3"
          >
            <span className="min-w-0 break-words">{t("publicAcme.issuedNextStep", { cn: issued })}</span>
            <button
              type="button"
              onClick={() => navigate("targets", issuedId ? "targets/new/" + issuedId : undefined)}
              className="shrink-0 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
            >
              {t("publicAcme.deployNow")}
            </button>
          </div>
        )}

        {accounts.length === 0 || providers.length === 0 ? (
          <div className="p-4 rounded-xl bg-amber-50 dark:bg-slate-800/90 border border-amber-400/70 dark:border-amber-500/50 text-xs text-slate-900 dark:text-slate-100 leading-relaxed">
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
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">{t("publicAcme.keyAlgorithm")}</label>
                <select
                  value={ordKeyAlg}
                  onChange={(e) => setOrdKeyAlg(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                  {t("publicAcme.acmeProfileLabel")} <span className="text-slate-500">{t("publicAcme.optional")}</span>
                </label>
                <select
                  value={ordProfile}
                  onChange={(e) => setOrdProfile(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>

            <div>
              <label className="block text-xs font-medium mb-1">
                {t("publicAcme.additionalSanDomains")}{" "}
                <span className="text-slate-500">{t("publicAcme.optionalCommaSeparatedE")}</span>
              </label>
              <input
                value={ordSANs}
                onChange={(e) => setOrdSANs(e.target.value)}
                placeholder={t("publicAcme.orderSanPlaceholder")}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>

            <DnsCheckPanel
              accountId={ordAccId}
              domains={[ordCN, ...ordSANs.split(",")]
                .map((s) => s.trim())
                .filter((s, i, all) => s && all.indexOf(s) === i)}
            />

            <button
              type="submit"
              disabled={running}
              className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-sm font-semibold cursor-pointer"
            >
              {running ? t("publicAcme.runningAcmeDns01") : t("publicAcme.obtainCertificateNowVia")}
            </button>
          </form>
        )}

        {job && (
          <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-2">
            <h4 className="text-sm font-semibold break-all">{t("publicAcme.jobLogTitle", { subject: job.subject })}</h4>
            <AcmeJobSteps job={job} />
          </div>
        )}
      </div>

      <div className="max-w-3xl mt-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <AcmeJobHistory kind="order" refreshKey={historyKey} />
      </div>
    </>
  );
}
