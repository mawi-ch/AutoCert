import { useEffect, useState, type ReactNode } from "react";
import { ArrowLeft, ArrowRight, Award, Check, CircleAlert, Globe, Play, Plus, Upload } from "lucide-react";
import { apiRequest, asArray, type ACMEAccountItem, type CertItem, type DNSProviderItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { dnsAllowed, splitNames } from "../../lib/certState";
import { Button } from "../../components/ui/Button";
import { SidePanel } from "../../components/ui/SidePanel";
import { Hint, StepBar, fieldInput as input, fieldLabel as label } from "../../components/ui/Steps";
import { ErrorText } from "../../components/ErrorText";
import { KeyAlgorithmHint } from "../../components/KeyAlgorithmHint";
import { AcmeJobSteps, useAcmeJob } from "../public-acme/AcmeJobLog";
import { DnsCheckPanel } from "../public-acme/DnsCheckPanel";
import { deployable } from "../targets/ConnectSystemPanel";

export type CertSource = "internal" | "public";

const CHAPTER = { internal: "04-internal-pki-acme-and-crl.md", public: "03-public-certificates-and-dns.md" } as const;

/**
 * Guided way to a certificate: source -> names (checked live against what the CA or DNS provider allows)
 * -> issue or order -> roll out to systems. Rare options (CSR, IPs, subject, ACME profile) stay in the full forms.
 */
export function NewCertificatePanel({ initial, onClose, onImport }: { initial?: CertSource; onClose: () => void; onImport: () => void }) {
  const { t } = useI18n();
  const can = useCan();
  const { cas, targets, navigate, setHelpOpen, busy, setBusy, loadTenantScopedData, selectedTenantId, token } = useApp();
  const [step, setStep] = useState(initial ? 1 : 0);
  const [source, setSource] = useState<CertSource>(initial ?? "internal");
  const [accounts, setAccounts] = useState<ACMEAccountItem[] | null>(null);
  const [providers, setProviders] = useState<DNSProviderItem[]>([]);
  const [name, setName] = useState("");
  const [cn, setCn] = useState("");
  const [sans, setSans] = useState("");
  const [keyAlg, setKeyAlg] = useState("ECDSA-P256");
  const [profile, setProfile] = useState("tls_server");
  const [caId, setCaId] = useState("");
  const [days, setDays] = useState(90);
  const [accId, setAccId] = useState("");
  const [dnsId, setDnsId] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [issued, setIssued] = useState<{ id: string; profile: string } | null>(null);
  const [orderError, setOrderError] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [results, setResults] = useState<Record<string, { ok: boolean; text: string }>>({});

  useEffect(() => {
    Promise.all([
      apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts").catch(() => [] as ACMEAccountItem[]),
      apiRequest<DNSProviderItem[]>("/api/v1/dns-providers").catch(() => [] as DNSProviderItem[]),
    ]).then(([a, d]) => {
      setAccounts(asArray(a));
      setProviders(asArray(d));
    });
  }, []);

  const subCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");
  const ca = subCAs.find((c) => c.id === caId) ?? (subCAs.length === 1 ? subCAs[0] : undefined);
  const acc = accounts?.find((a) => a.id === accId) ?? (accounts?.length === 1 ? accounts[0] : undefined);
  const dns = providers.find((p) => p.id === dnsId) ?? (providers.length === 1 ? providers[0] : undefined);
  const maxDays = ca?.max_leaf_validity_days && ca.max_leaf_validity_days > 0 ? ca.max_leaf_validity_days : 397;
  const names = splitNames([cn, sans].join(","));
  // Names the CA (RFC 5280 name constraints) or the DNS provider (allowed domains) would refuse.
  const refused =
    source === "internal"
      ? names.filter((n) => !dnsAllowed(n, ca?.name_constraints_dns, ca?.name_constraints_excluded_dns))
      : names.filter((n) => !dnsAllowed(n, dns?.allowed_domains));
  const ready = { internal: subCAs.length > 0, public: !!accounts?.length && providers.length > 0 };
  // A direct link into a source that is not set up yet starts at the choice, where the missing piece is named.
  useEffect(() => {
    if (accounts !== null && !ready[source]) setStep(0);
    // eslint-disable-next-line react-hooks/exhaustive-deps -- only once the prerequisites are known
  }, [accounts]);
  const namesValid =
    !!name.trim() && !!cn.trim() && refused.length === 0 && (source === "internal" ? !!ca && days > 0 && days <= maxDays : !!acc && !!dns);

  const job = useAcmeJob(jobId, (j) => {
    if (j.status === "ok" && j.cert_id) {
      setIssued({ id: j.cert_id, profile: "tls_server" });
      void loadTenantScopedData(selectedTenantId, token);
    } else setOrderError(j.error ?? t("publicAcme.jobFailed"));
  });
  const running = busy || job?.status === "running";

  async function issue() {
    setBusy(true);
    setOrderError("");
    try {
      if (source === "internal") {
        const c = await apiRequest<CertItem>("/api/v1/certificates/internal", {
          method: "POST",
          body: {
            name: name.trim(),
            sub_ca_id: ca?.id,
            profile,
            common_name: cn.trim(),
            san_dns: splitNames(sans),
            key_algorithm: keyAlg,
            validity_days: days,
          },
        });
        setIssued({ id: c.id, profile: c.profile });
        await loadTenantScopedData(selectedTenantId, token);
      } else {
        const r = await apiRequest<{ job_id: string }>("/api/v1/certificates/public", {
          method: "POST",
          body: {
            name: name.trim(),
            common_name: cn.trim(),
            san_dns: splitNames(sans),
            key_algorithm: keyAlg,
            acme_account_id: acc?.id,
            dns_provider_id: dns?.id,
          },
        });
        setJobId(r.job_id);
      }
    } catch (err) {
      setOrderError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  // One after another: assignment first, then the rollout; every system reports on its own.
  async function rollOut() {
    if (!issued) return;
    setBusy(true);
    for (const id of chosen) {
      try {
        await apiRequest(`/api/v1/targets/${id}/assign`, { method: "PUT", body: { assigned_cert_id: issued.id } });
        const r = await apiRequest<{ message: string }>(`/api/v1/targets/${id}/deploy`, { method: "POST" });
        setResults((x) => ({ ...x, [id]: { ok: true, text: r.message || t("targets.deploymentTriggered") } }));
      } catch (err) {
        setResults((x) => ({ ...x, [id]: { ok: false, text: (err as Error).message } }));
      }
    }
    setBusy(false);
    setChosen([]);
    await loadTenantScopedData(selectedTenantId, token);
  }

  const steps = [t("vault.ncStepSource"), t("vault.ncStepNames"), t("vault.ncStepIssue"), t("vault.ncStepDeploy")];
  const valid = [ready[source], namesValid, !!issued, true];
  const finish = () => (issued ? navigate("vault", issued.id) : onClose());
  const footer = (
    <>
      {issued ? (
        <span />
      ) : (
        <Button variant="ghost" disabled={running} onClick={() => (step === 0 ? onClose() : setStep(step - 1))}>
          <ArrowLeft className="w-4 h-4" aria-hidden="true" /> {step === 0 ? t("confirm.cancel") : t("wizard.back")}
        </Button>
      )}
      {step < 3 ? (
        <Button variant="primary" disabled={!valid[step]} onClick={() => setStep(step + 1)}>
          {t("wizard.next")} <ArrowRight className="w-4 h-4" aria-hidden="true" />
        </Button>
      ) : (
        <Button variant="primary" disabled={busy} onClick={finish}>
          <Check className="w-4 h-4" aria-hidden="true" /> {t("vault.ncDone")}
        </Button>
      )}
    </>
  );

  const tile = (id: CertSource, icon: ReactNode, title: string, hint: string) => (
    <button
      key={id}
      type="button"
      onClick={() => setSource(id)}
      aria-pressed={source === id}
      className={`flex items-start gap-3 p-3 rounded-lg border text-left cursor-pointer transition-colors [&>svg]:w-5 [&>svg]:h-5 [&>svg]:shrink-0 [&>svg]:mt-0.5 ${
        source === id ? "border-accent-ink bg-accent-soft" : "border-line-strong hover:bg-raised"
      }`}
    >
      {icon}
      <span className="min-w-0">
        <span className="block text-sm font-semibold">{title}</span>
        <span className="block text-xs text-ink-muted">{hint}</span>
      </span>
    </button>
  );

  return (
    <SidePanel title={t("vault.newCertificate")} onClose={onClose} footer={footer}>
      <div className="space-y-6">
        <StepBar steps={steps} step={step} onStep={setStep} locked={!!issued || running} />

        {step === 0 && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("vault.ncSourceQ")}</h3>
            <div className="grid grid-cols-1 gap-2">
              {tile("internal", <Award />, t("vault.newInternal"), t("vault.newInternalHint"))}
              {tile("public", <Globe />, t("vault.newPublic"), t("vault.newPublicHint"))}
              <button
                type="button"
                onClick={onImport}
                className="flex items-start gap-3 p-3 rounded-lg border border-line-strong text-left cursor-pointer hover:bg-raised"
              >
                <Upload className="w-5 h-5 shrink-0 mt-0.5" aria-hidden="true" />
                <span className="min-w-0">
                  <span className="block text-sm font-semibold">{t("vault.importExistingCertificatePfx")}</span>
                  <span className="block text-xs text-ink-muted">{t("vault.newImportHint")}</span>
                </span>
              </button>
            </div>
            {!ready[source] && accounts !== null ? (
              <div className="p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-sm space-y-2">
                <p>{t(source === "internal" ? "vault.ncNoSubCa" : "vault.ncNoAcme")}</p>
                <div className="flex flex-wrap gap-2">
                  {source === "internal" ? (
                    <Button size="sm" onClick={() => navigate("pki", "sub")}>
                      {t("targets.noIssuingCaAction")}
                    </Button>
                  ) : (
                    <>
                      {!accounts?.length && (
                        <Button size="sm" onClick={() => navigate("public_acme", "accounts")}>
                          {t("publicAcme.publicCasAccounts")}
                        </Button>
                      )}
                      {providers.length === 0 && (
                        <Button size="sm" onClick={() => navigate("public_acme", "dns")}>
                          {t("publicAcme.dns01ProvidersTemplates")}
                        </Button>
                      )}
                    </>
                  )}
                </div>
              </div>
            ) : (
              <Hint onMore={() => setHelpOpen(CHAPTER[source])}>
                {t(source === "internal" ? "vault.ncHintInternal" : "vault.ncHintPublic")}
              </Hint>
            )}
          </section>
        )}

        {step === 1 && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("vault.ncNamesQ")}</h3>
            <div>
              <label htmlFor="nc-cn" className={label}>
                {t("vault.ncCn")}
              </label>
              <input
                id="nc-cn"
                value={cn}
                onChange={(e) => {
                  // The display name follows the main name until someone types their own.
                  if (name === cn) setName(e.target.value);
                  setCn(e.target.value);
                }}
                placeholder={t("publicAcme.orderCnPlaceholder")}
                className={`${input} font-mono`}
              />
            </div>
            <div>
              <label htmlFor="nc-sans" className={label}>
                {t("vault.ncSans")}
              </label>
              <input id="nc-sans" value={sans} onChange={(e) => setSans(e.target.value)} placeholder={t("publicAcme.orderSanPlaceholder")} className={`${input} font-mono`} />
            </div>
            <div>
              <label htmlFor="nc-name" className={label}>
                {t("vault.ncName")}
              </label>
              <input id="nc-name" value={name} onChange={(e) => setName(e.target.value)} className={input} />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {source === "internal" ? (
                <>
                  {subCAs.length > 1 && (
                    <div className="sm:col-span-2">
                      <label htmlFor="nc-ca" className={label}>
                        {t("vault.ncCa")}
                      </label>
                      <select id="nc-ca" value={ca?.id ?? ""} onChange={(e) => setCaId(e.target.value)} className={input}>
                        <option value="">{t("vault.ncCaPick")}</option>
                        {subCAs.map((c) => (
                          <option key={c.id} value={c.id}>
                            {c.common_name}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  <div>
                    <label htmlFor="nc-profile" className={label}>
                      {t("vault.ncProfile")}
                    </label>
                    <select id="nc-profile" value={profile} onChange={(e) => setProfile(e.target.value)} className={input}>
                      <option value="tls_server">TLS Server</option>
                      <option value="tls_server_client">TLS Server + Client (mTLS)</option>
                      <option value="domain_controller">Windows DC (LDAPS + KDC)</option>
                      <option value="exchange_mail">Microsoft Exchange</option>
                      <option value="nps_radius">Windows NPS (RADIUS 802.1X)</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="nc-days" className={label}>
                      {t("vault.ncDays", { max: maxDays })}
                    </label>
                    <input
                      id="nc-days"
                      type="number"
                      min={1}
                      max={maxDays}
                      value={days}
                      onChange={(e) => setDays(Number(e.target.value))}
                      className={input}
                    />
                  </div>
                </>
              ) : (
                <>
                  {(accounts?.length ?? 0) > 1 && (
                    <div>
                      <label htmlFor="nc-acc" className={label}>
                        {t("publicAcme.publicCaAccount")}
                      </label>
                      <select id="nc-acc" value={acc?.id ?? ""} onChange={(e) => setAccId(e.target.value)} className={input}>
                        <option value="" />
                        {accounts?.map((a) => (
                          <option key={a.id} value={a.id}>
                            {a.name}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  {providers.length > 1 && (
                    <div>
                      <label htmlFor="nc-dns" className={label}>
                        {t("publicAcme.dns01ApiProvider")}
                      </label>
                      <select id="nc-dns" value={dns?.id ?? ""} onChange={(e) => setDnsId(e.target.value)} className={input}>
                        <option value="" />
                        {providers.map((p) => (
                          <option key={p.id} value={p.id}>
                            {p.name} ({p.provider_code})
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </>
              )}
              <div className="sm:col-span-2">
                <label htmlFor="nc-alg" className={label}>
                  {t("publicAcme.keyAlgorithm")}
                </label>
                <select id="nc-alg" value={keyAlg} onChange={(e) => setKeyAlg(e.target.value)} className={input}>
                  <option value="ECDSA-P256">{t("publicAcme.ecdsaP256Modern")}</option>
                  <option value="ECDSA-P384">ECDSA P-384</option>
                  <option value="RSA-4096">{t("publicAcme.rsa4096MaximumCompatibility")}</option>
                </select>
                <KeyAlgorithmHint alg={keyAlg} profile={source === "internal" ? profile : undefined} />
              </div>
            </div>

            {/* Live check: only what would fail later, so nothing has to be read when all is fine. */}
            {refused.length > 0 ? (
              <p className="flex items-start gap-2 text-sm text-rose-700 dark:text-rose-300" role="alert">
                <CircleAlert className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
                {t(source === "internal" ? "vault.ncRefusedCa" : "vault.ncRefusedDns", {
                  names: refused.join(", "),
                  by: (source === "internal" ? ca?.common_name : dns?.name) ?? "",
                })}
              </p>
            ) : (
              source === "public" && acc && names.length > 0 && <DnsCheckPanel accountId={acc.id} domains={names} />
            )}
            <Hint>
              {t("vault.ncMoreOptions")}{" "}
              <button
                type="button"
                onClick={() => navigate(source === "internal" ? "pki" : "public_acme", source === "internal" ? "overview/issue" : "order")}
                className="text-accent-ink hover:underline cursor-pointer"
              >
                {t("vault.ncFullForm")}
              </button>
            </Hint>
          </section>
        )}

        {step === 2 && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("vault.ncIssueQ")}</h3>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
              <dt className="text-ink-muted">{t("vault.ncSumSource")}</dt>
              <dd className="min-w-0 break-words">
                {source === "internal" ? `${t("vault.newInternal")} · ${ca?.common_name ?? ""}` : `${t("vault.newPublic")} · ${acc?.name ?? ""} · ${dns?.name ?? ""}`}
              </dd>
              <dt className="text-ink-muted">{t("vault.ncSumNames")}</dt>
              <dd className="min-w-0 font-mono text-xs [overflow-wrap:anywhere] pt-0.5">{names.join(", ")}</dd>
              <dt className="text-ink-muted">{t("vault.ncName")}</dt>
              <dd className="min-w-0 break-words">{name}</dd>
              <dt className="text-ink-muted">{t("publicAcme.keyAlgorithm")}</dt>
              <dd>{keyAlg}</dd>
            </dl>
            {!issued && !running && !orderError && (
              <Button variant="primary" disabled={running || !can("issue_cert")} onClick={issue}>
                <Play className="w-4 h-4" aria-hidden="true" /> {t(source === "internal" ? "vault.ncIssue" : "vault.ncOrder")}
              </Button>
            )}
            {job && (
              <div className="p-3 rounded-lg border border-line bg-inset">
                <AcmeJobSteps job={job} />
              </div>
            )}
            {issued && (
              <p role="status" className="flex items-center gap-2 text-sm text-emerald-700 dark:text-emerald-300">
                <Check className="w-4 h-4" aria-hidden="true" /> {t("vault.ncIssued", { name })}
              </p>
            )}
            {orderError && (
              <div className="p-3 rounded-lg border border-rose-500/30 bg-rose-500/5 text-sm space-y-2">
                <ErrorText text={orderError} />
                <Button
                  size="sm"
                  onClick={() => setOrderError("")}
                >
                  {t("vault.ncRetry")}
                </Button>
              </div>
            )}
            {source === "public" && !issued && <Hint>{t("vault.ncOrderHint")}</Hint>}
          </section>
        )}

        {step === 3 && issued && (
          <section className="space-y-4">
            <h3 className="text-base font-semibold">{t("vault.ncDeployQ")}</h3>
            {!deployable({ status: "issued", profile: issued.profile } as CertItem) ? (
              <Hint>{t("vault.ncClientCert")}</Hint>
            ) : (
              <>
                {targets.length === 0 ? (
                  <p className="text-sm text-ink-muted">{t("vault.ncNoTargets")}</p>
                ) : (
                  <ul className="divide-y divide-line rounded-lg border border-line">
                    {targets.map((tg) => (
                      <li key={tg.id} className="px-3 py-2 text-sm">
                        <label className="flex items-center gap-2.5 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={!can("deploy_target") || busy}
                            checked={chosen.includes(tg.id)}
                            onChange={(e) => setChosen(e.target.checked ? [...chosen, tg.id] : chosen.filter((x) => x !== tg.id))}
                          />
                          <span className="font-medium min-w-0 break-words">{tg.name}</span>
                          {tg.assigned_cert_id && tg.assigned_cert_id !== issued.id && (
                            <span className="text-xs text-ink-faint">{t("vault.ncReplaces")}</span>
                          )}
                        </label>
                        {results[tg.id] && (
                          <div className={`mt-1 ml-6 text-xs ${results[tg.id].ok ? "text-ink-muted" : "text-rose-700 dark:text-rose-300"}`}>
                            {results[tg.id].ok ? results[tg.id].text : <ErrorText text={results[tg.id].text} />}
                          </div>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
                <div className="flex flex-wrap gap-2">
                  {targets.length > 0 && can("deploy_target") && (
                    <Button variant="primary" disabled={busy || chosen.length === 0} onClick={rollOut}>
                      <Play className="w-4 h-4" aria-hidden="true" /> {t("vault.ncDeployNow", { count: chosen.length })}
                    </Button>
                  )}
                  {can("export_key") && (
                    <Button onClick={() => navigate("targets", "targets/new/" + issued.id)}>
                      <Plus className="w-4 h-4" aria-hidden="true" /> {t("targets.connectTitle")}
                    </Button>
                  )}
                </div>
                <Hint>{t("vault.ncDeployHint")}</Hint>
              </>
            )}
          </section>
        )}
      </div>
    </SidePanel>
  );
}
