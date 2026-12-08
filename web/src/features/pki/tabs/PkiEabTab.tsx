import React, { useState } from "react";
import { useI18n } from "../../../i18n";
import { Copy } from "lucide-react";
import { apiRequest, type DNSProviderItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { usePkiCtx } from "../PkiContext";

export function PkiEabTab({ onCreated, providers = [] }: { onCreated?: () => void; providers?: DNSProviderItem[] }) {
  const { t } = useI18n();
  const { token, busy, setBusy, selectedTenantId, pushToast, loadTenantScopedData, navigate } = useApp();
  const { eabSubCA, subCAs } = usePkiCtx();
  // Ziel: "ca:<id>" (interner ACME) oder "dp:<id>" (Public-ACME-Proxy); Standard ist die aktive Sub-CA.
  const [target, setTarget] = useState("");
  const effectiveTarget = target || (eabSubCA ? `ca:${eabSubCA}` : "");
  const [eabCidrs, setEabCidrs] = useState("");
  const [eabDesc, setEabDesc] = useState("");
  const [eabDomains, setEabDomains] = useState("");
  const [eabSnippet, setEabSnippet] = useState("");
  async function handleCreateEAB(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<{
        kid: string;
        hmac_key: string;
        directory_url: string;
        allowed_domains: string[];
      }>("/api/v1/acme/eab", {
        method: "POST",
        body: {
          sub_ca_id: effectiveTarget.startsWith("ca:") ? effectiveTarget.slice(3) : "",
          dns_provider_id: effectiveTarget.startsWith("dp:") ? effectiveTarget.slice(3) : "",
          description: eabDesc,
          allowed_domains: eabDomains
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          allowed_cidrs: eabCidrs
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          allow_preauthorized: true,
        },
      });
      setEabSnippet(
        `# ACME Directory URL:\n${out.directory_url}\n\n` +
          `# EAB Key ID:   ${out.kid}\n# EAB HMAC Key: ${out.hmac_key}\n\n` +
          `# Synology / Linux (certbot):\ncertbot certonly --standalone --server "${out.directory_url}" \\\n  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" -d ${out.allowed_domains[0]}\n\n` +
          `# Windows (win-acme):\nwacs.exe --baseuri "${out.directory_url}" --eab-key-identifier "${out.kid}" --eab-key "${out.hmac_key}" --target manual --host ${out.allowed_domains[0]}`
      );
      pushToast("ok", t("pki.acmeEabProvisionerToken"));
      await loadTenantScopedData(selectedTenantId, token);
      onCreated?.();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="space-y-4 max-w-3xl">
        <div className="p-4 rounded-2xl bg-sky-500/10 border border-sky-500/30 text-xs space-y-1.5">
          <div className="font-bold text-sky-800 dark:text-sky-200">{t("pki.internalAcmeVsPublic")}</div>
          <p className="text-slate-700 dark:text-slate-300">{t("pki.selectionGuessedDomainName")}</p>
          <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px] text-slate-800 dark:text-slate-200">
            <li>{t("pki.internalCertOwnIssuing")}</li>
            <li>{t("pki.publicCertLetS")}</li>
          </ul>
        </div>
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 max-w-2xl">
          <h3 className="text-base font-bold mb-3">{t("pki.internalAcmeEabGenerator")}</h3>
          {subCAs.length === 0 && providers.length === 0 && (
            <div role="status" className="mb-3 p-3 rounded-xl border border-amber-500/40 bg-amber-500/10 text-xs flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0">{t("pki.noActiveSubCaHint")}</span>
              <button
                type="button"
                onClick={() => navigate("pki", "setup")}
                className="shrink-0 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
              >
                {t("pki.goToSetup")}
              </button>
            </div>
          )}
          <form onSubmit={handleCreateEAB} className="space-y-3">
            <select
              aria-label={t("pki.eabTarget")}
              value={effectiveTarget}
              onChange={(e) => setTarget(e.target.value)}
              required
              className="w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            >
              <option value="">{t("pki.eabTarget")}</option>
              <optgroup label={t("pki.eabTargetInternal")}>
                {subCAs.map((s) => (
                  <option key={s.id} value={`ca:${s.id}`}>
                    {s.common_name} ({s.slug})
                  </option>
                ))}
              </optgroup>
              {providers.length > 0 && (
                <optgroup label={t("pki.eabTargetProxy")}>
                  {providers.map((p) => (
                    <option key={p.id} value={`dp:${p.id}`}>
                      {p.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
            <input
              placeholder={t("pki.descriptionEGSynology")}
              value={eabDesc}
              onChange={(e) => setEabDesc(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
            />
            <input
              aria-label={t("pki.allowedFqdnsWildcardsE")}
              placeholder={t("pki.allowedFqdnsWildcardsE")}
              value={eabDomains}
              onChange={(e) => setEabDomains(e.target.value)}
              required
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <p className="text-xs text-slate-500 dark:text-slate-400">{t("common.domainPatternHelp")}</p>
            <input
              aria-label={t("pki.eabCidrsOptional")}
              placeholder={t("pki.eabCidrsOptional")}
              value={eabCidrs}
              onChange={(e) => setEabCidrs(e.target.value)}
              className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
            />
            <button
              type="submit"
              disabled={busy || !effectiveTarget}
              className="w-full py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("pki.generateEabToken")}
            </button>
          </form>
          {eabSnippet && (
            <div className="mt-3 relative">
              <button
                onClick={() => {
                  navigator.clipboard.writeText(eabSnippet);
                  pushToast("ok", t("pki.commandsCopiedClipboard"));
                }}
                className="absolute top-2 right-2 p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
              </button>
              <pre className="p-3 rounded-xl bg-slate-950 text-xs text-sky-300 overflow-x-auto">{eabSnippet}</pre>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
