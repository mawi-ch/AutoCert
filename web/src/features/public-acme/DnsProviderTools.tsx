import React, { useState } from "react";
import { FlaskConical, Save, X } from "lucide-react";
import { apiRequest, type DNSProviderItem } from "../../api";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { AcmeJobHistory, AcmeJobSteps, useAcmeJob } from "./AcmeJobLog";
import { plainInputProps } from "../../lib/noAutofill";

const input =
  "w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";

/** Edit (name, challenge zone, propagation time) and DNS-01 test run without a CA for a DNS provider. */
export function DnsProviderTools({
  provider,
  onClose,
  onSaved,
  pushToast,
}: {
  provider: DNSProviderItem;
  onClose: () => void;
  onSaved: () => Promise<void>;
  pushToast: (kind: "ok" | "err", text: string) => void;
}) {
  const { t } = useI18n();
  const [name, setName] = useState(provider.name);
  const [alias, setAlias] = useState(provider.challenge_alias_domain ?? "");
  const [allowedDomains, setAllowedDomains] = useState((provider.allowed_domains ?? []).join(", "));
  const [timeout, setTimeoutSecs] = useState(provider.propagation_timeout_seconds || 90);
  const [saving, setSaving] = useState(false);
  const [domain, setDomain] = useState("");
  const [jobId, setJobId] = useState<string | null>(null);
  const [historyKey, setHistoryKey] = useState(0);
  const job = useAcmeJob(jobId, () => setHistoryKey((k) => k + 1));

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      await apiRequest(`/api/v1/dns-providers/${provider.id}`, {
        method: "PUT",
        body: {
          name,
          challenge_alias_domain: alias,
          allowed_domains: allowedDomains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          propagation_timeout_seconds: timeout,
        },
      });
      pushToast("ok", t("publicAcme.providerUpdated", { name }));
      await onSaved();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function test(e: React.FormEvent) {
    e.preventDefault();
    try {
      const r = await apiRequest<{ job_id: string }>(`/api/v1/dns-providers/${provider.id}/test`, { method: "POST", body: { domain } });
      setJobId(r.job_id);
      setHistoryKey((k) => k + 1);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  return (
    <div className="mt-4 p-4 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-5">
      <div className="flex items-center justify-between gap-3">
        <h4 className="text-sm font-bold break-all">{t("publicAcme.providerToolsTitle", { name: provider.name })}</h4>
        <button type="button" onClick={onClose} aria-label={t("publicAcme.toolsClose")} className="p-1.5 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer">
          <X className="w-4 h-4" aria-hidden="true" />
        </button>
      </div>

      <form onSubmit={save} autoComplete="off" className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 items-end">
          <div className="sm:col-span-2 min-w-0">
            <Field label={t("common.name")}>
              <input value={name} onChange={(e) => setName(e.target.value)} required autoComplete="off" className={input} />
            </Field>
          </div>
          <div className="min-w-0">
            <Field label={t("publicAcme.propagationSeconds")}>
              <input type="number" min={10} max={600} value={timeout} onChange={(e) => setTimeoutSecs(Number(e.target.value))} className={input} />
            </Field>
          </div>
        </div>
        <Field label={t("publicAcme.isolatedCnameChallengeZone")} hint={t("publicAcme.aliasHint")}>
          <input
            value={alias}
            onChange={(e) => setAlias(e.target.value)}
            {...plainInputProps}
            placeholder="acme-auth.example.com"
            className={`${input} font-mono`}
          />
        </Field>
        <Field label={t("publicAcme.allowedDomainsLabel")} hint={t("publicAcme.allowedDomainsHint")}>
          <input
            value={allowedDomains}
            onChange={(e) => setAllowedDomains(e.target.value)}
            {...plainInputProps}
            placeholder="*.firma.ch, example.org"
            className={`${input} font-mono`}
          />
        </Field>
        <div>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
          >
            <Save className="w-3.5 h-3.5" aria-hidden="true" /> {t("publicAcme.toolsSave")}
          </button>
        </div>
      </form>

      <form onSubmit={test} autoComplete="off" className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
        <p className="text-xs text-slate-600 dark:text-slate-300">{t("publicAcme.dnsTestHint")}</p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="flex-1 min-w-0 basis-60">
            <Field label={t("publicAcme.dnsTestDomain")}>
              <input value={domain} onChange={(e) => setDomain(e.target.value)} required autoComplete="off" placeholder="www.firma.ch" className={`${input} font-mono`} />
            </Field>
          </div>
          <button
            type="submit"
            disabled={job?.status === "running"}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold cursor-pointer"
          >
            <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" /> {t("publicAcme.dnsTestRun")}
          </button>
        </div>
        {job && <AcmeJobSteps job={job} />}
      </form>

      <AcmeJobHistory kind="dns_test" refreshKey={historyKey} />
    </div>
  );
}
