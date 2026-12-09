import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Info,
  OctagonAlert,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";
import { apiRequest, isAbortError } from "../../api";
import { useI18n, type MessageKey } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { CopyButton } from "../../components/CopyButton";

interface CertSummary {
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  serial: string;
  sha256: string;
  key: string;
  signature: string;
  is_ca: boolean;
  self_signed: boolean;
}
interface Check {
  id: string;
  status: "ok" | "warn" | "fail" | "info";
  args?: Record<string, string>;
}
interface Inspection {
  leaf: CertSummary;
  san_dns?: string[];
  san_ips?: string[];
  san_emails?: string[];
  key_usage?: string[];
  ext_key_usage?: string[];
  crl_urls?: string[];
  ocsp_urls?: string[];
  aia_urls?: string[];
  chain: CertSummary[];
  checks: Check[];
}

// Text per check and result; if a combination is missing, the check's ok text applies.
const TEXT: Record<string, MessageKey> = {
  "chain:ok": "vault.chkChainOk",
  "chain:fail": "vault.chkChainFail",
  "validity:ok": "vault.chkValidityOk",
  "validity:warn": "vault.chkValidityWarn",
  "validity:fail": "vault.chkValidityFail",
  "not_yet_valid:fail": "vault.chkNotYetValid",
  "key_match:ok": "vault.chkKeyOk",
  "key_match:fail": "vault.chkKeyFail",
  "key_match:info": "vault.chkKeyExternal",
  "strength:ok": "vault.chkStrengthOk",
  "strength:fail": "vault.chkStrengthFail",
  "revocation_urls:ok": "vault.chkUrlsOk",
  "revocation_urls:warn": "vault.chkUrlsWarn",
  "revocation_urls:info": "vault.chkUrlsNone",
  "revoked:ok": "vault.chkNotRevoked",
  "revoked:fail": "vault.chkRevoked",
  "crl_online:ok": "vault.chkCrlOnlineOk",
  "crl_online:fail": "vault.chkCrlOnlineFail",
  "crl_online:warn": "vault.chkCrlOnlineWarn",
  "crl_online:info": "vault.chkCrlOnlineNone",
};

const STYLE = {
  ok: { Icon: CheckCircle2, cls: "text-emerald-600 dark:text-emerald-400" },
  warn: { Icon: AlertTriangle, cls: "text-amber-600 dark:text-amber-400" },
  fail: { Icon: OctagonAlert, cls: "text-rose-600 dark:text-rose-400" },
  info: { Icon: Info, cls: "text-slate-500 dark:text-slate-400" },
} as const;

const STATUS_TEXT: Record<string, MessageKey> = {
  ok: "vault.chkStatusOk",
  warn: "vault.chkStatusWarn",
  fail: "vault.chkStatusFail",
  info: "vault.chkStatusInfo",
};

const day = (s: string) => s.slice(0, 10);

/** Checks (traffic light), details and chain of a certificate; calls /inspect when opened. */
export function CertInspectPanel({ certId }: { certId: string }) {
  const { t } = useI18n();
  const can = useCan();
  const [data, setData] = useState<Inspection | null>(null);
  const [err, setErr] = useState("");
  const [loading, setLoading] = useState(false);

  async function load(online: boolean, signal?: AbortSignal) {
    setLoading(true);
    try {
      const res = await apiRequest<Inspection>(
        `/api/v1/certificates/${certId}/inspect${online ? "?online=1" : ""}`,
        { signal },
      );
      if (signal?.aborted) return;
      setData(res);
      setErr("");
    } catch (e) {
      if (isAbortError(e)) return;
      setErr((e as Error).message);
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }
  useEffect(() => {
    const ac = new AbortController();
    void load(false, ac.signal);
    return () => ac.abort();
  }, [certId]);

  if (err)
    return <p className="text-xs text-rose-600 dark:text-rose-400">{err}</p>;
  if (!data)
    return <p className="text-xs text-slate-500">{t("vault.chkLoading")}</p>;

  const rows: [string, string | undefined][] = [
    [t("vault.detSubject"), data.leaf.subject],
    [t("vault.detIssuer"), data.leaf.issuer],
    [
      t("vault.detValidity"),
      `${day(data.leaf.not_before)} – ${day(data.leaf.not_after)}`,
    ],
    [t("vault.detKey"), data.leaf.key],
    [t("vault.detSignature"), data.leaf.signature],
    [
      t("vault.sanDnsEntries"),
      [
        ...(data.san_dns ?? []),
        ...(data.san_ips ?? []),
        ...(data.san_emails ?? []),
      ].join(", "),
    ],
    [
      t("vault.detKeyUsage"),
      [...(data.key_usage ?? []), ...(data.ext_key_usage ?? [])].join(", "),
    ],
    [t("vault.detCrl"), data.crl_urls?.join(", ")],
    [t("vault.detOcsp"), data.ocsp_urls?.join(", ")],
    [t("vault.detAia"), data.aia_urls?.join(", ")],
  ];

  return (
    <div className="space-y-3">
      <section
        aria-labelledby="cert-checks"
        className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 id="cert-checks" className="text-sm font-bold">
            {t("vault.chkTitle")}
          </h4>
          {can("probe") && (
            <button
              type="button"
              onClick={() => void load(true)}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 disabled:opacity-50 text-[11px] font-semibold cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`}
                aria-hidden="true"
              />
              {t("vault.chkCrlOnlineButton")}
            </button>
          )}
        </div>
        <ul className="space-y-1.5">
          {data.checks.map((c) => {
            const s = STYLE[c.status] ?? STYLE.info;
            const key = TEXT[`${c.id}:${c.status}`];
            return (
              <li key={c.id} className="flex items-start gap-2 text-xs">
                <s.Icon
                  className={`w-4 h-4 shrink-0 ${s.cls}`}
                  aria-hidden="true"
                />
                <span className="min-w-0 break-words">
                  <span className="sr-only">
                    {t(STATUS_TEXT[c.status] ?? "vault.chkStatusInfo")}:{" "}
                  </span>
                  {key ? t(key, c.args ?? {}) : c.id}
                </span>
              </li>
            );
          })}
        </ul>
      </section>

      <details className="p-4 rounded-xl border border-slate-200 dark:border-slate-800">
        <summary className="cursor-pointer text-sm font-bold">
          {t("vault.detTitle")}
        </summary>
        <dl className="mt-2 grid grid-cols-1 sm:grid-cols-[10rem_1fr] gap-x-3 gap-y-1 text-xs">
          {rows
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-slate-500">{k}</dt>
                <dd className="font-mono break-all">{v}</dd>
              </div>
            ))}
        </dl>
      </details>

      <details className="p-4 rounded-xl border border-slate-200 dark:border-slate-800">
        <summary className="cursor-pointer text-sm font-bold">
          {t("vault.chainTitle", { count: data.chain.length + 1 })}
        </summary>
        <ol className="mt-2 space-y-2 text-xs">
          {[data.leaf, ...data.chain].map((c, i) => (
            <li
              key={c.sha256}
              style={{ marginLeft: `${i * 0.75}rem` }}
              className="p-2 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
            >
              <div className="font-semibold break-words">{c.subject}</div>
              <div className="text-slate-500">
                {c.self_signed
                  ? t("vault.chainRoot")
                  : c.is_ca
                    ? t("vault.chainIntermediate")
                    : t("vault.chainLeaf")}{" "}
                · {t("vault.detValidUntil", { date: day(c.not_after) })}
              </div>
              <div className="flex items-start gap-1.5 mt-1">
                <code className="min-w-0 break-all text-[10px]">{`SHA-256 ${c.sha256}`}</code>
                <CopyButton text={c.sha256} />
              </div>
            </li>
          ))}
        </ol>
      </details>
    </div>
  );
}
