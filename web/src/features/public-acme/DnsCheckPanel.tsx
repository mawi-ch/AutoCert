import { useState } from "react";
import { CheckCircle2, AlertTriangle, XCircle, SearchCheck } from "lucide-react";
import { apiRequest } from "../../api";
import { useI18n, type MessageKey } from "../../i18n";

interface DnsResult {
  check: string;
  status: "ok" | "warn" | "fail";
  code: string;
  args?: Record<string, string>;
}

// Codes from internal/dnscheck -> texts (literals so the i18n check recognizes them as used).
const texts: Record<string, MessageKey> = {
  caa_allowed: "publicAcme.dnsCaaAllowed",
  caa_forbidden: "publicAcme.dnsCaaForbidden",
  caa_method: "publicAcme.dnsCaaMethod",
  caa_accounturi: "publicAcme.dnsCaaAccountUri",
  caa_critical: "publicAcme.dnsCaaCritical",
  caa_none: "publicAcme.dnsCaaNone",
  caa_issuer_unknown: "publicAcme.dnsCaaIssuerUnknown",
  caa_lookup_failed: "publicAcme.dnsLookupFailed",
  dnssec_ok: "publicAcme.dnsDnssecOk",
  dnssec_none: "publicAcme.dnsDnssecNone",
  dnssec_servfail: "publicAcme.dnsDnssecServfail",
  ns_ok: "publicAcme.dnsNsOk",
  ns_mismatch: "publicAcme.dnsNsMismatch",
  ns_unreachable: "publicAcme.dnsNsUnreachable",
  dns_error: "publicAcme.dnsLookupFailed",
};

/** Checks CAA, DNSSEC and name servers of the entered domains against the CA of the selected account and gives tips. */
export function DnsCheckPanel({ domains, accountId }: { domains: string[]; accountId: string }) {
  const { t } = useI18n();
  const [results, setResults] = useState<{ domain: string; items: DnsResult[] }[]>([]);
  const [error, setError] = useState("");
  const [running, setRunning] = useState(false);

  async function run() {
    setRunning(true);
    setError("");
    try {
      const out = [];
      for (const domain of domains) {
        const r = await apiRequest<{ results: DnsResult[] }>("/api/v1/dns-check", { method: "POST", body: { domain, acme_account_id: accountId } });
        out.push({ domain, items: r.results });
      }
      setResults(out);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setRunning(false);
    }
  }

  const icon = (s: DnsResult["status"]) =>
    s === "ok" ? (
      <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-500" aria-hidden="true" />
    ) : s === "warn" ? (
      <AlertTriangle className="w-4 h-4 shrink-0 text-amber-500" aria-hidden="true" />
    ) : (
      <XCircle className="w-4 h-4 shrink-0 text-rose-500" aria-hidden="true" />
    );
  const statusLabel = { ok: t("publicAcme.dnsStatusOk"), warn: t("publicAcme.dnsStatusWarn"), fail: t("publicAcme.dnsStatusFail") };

  return (
    <div className="space-y-2">
      <button
        type="button"
        onClick={() => void run()}
        disabled={running || domains.length === 0}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 text-xs font-semibold cursor-pointer"
      >
        <SearchCheck className="w-3.5 h-3.5" aria-hidden="true" /> {running ? t("publicAcme.dnsChecking") : t("publicAcme.dnsCheck")}
      </button>
      {error && <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">{error}</p>}
      {results.map((r) => (
        <div key={r.domain} className="p-3 rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs space-y-1.5">
          <div className="font-mono font-semibold break-all">{r.domain}</div>
          <ul className="space-y-1.5" aria-live="polite">
            {r.items.map((i) => (
              <li key={i.check} className="flex items-start gap-2 min-w-0">
                {icon(i.status)}
                <span className="sr-only">{statusLabel[i.status]}:</span>
                <span className="min-w-0 break-words">
                  {t(texts[i.code] ?? "publicAcme.dnsLookupFailed", i.args ?? {})}
                  {i.code === "caa_none" && i.args?.record && (
                    <code className="block mt-1 p-1.5 rounded bg-white dark:bg-slate-900 font-mono break-all select-all">{i.args.record}</code>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}
