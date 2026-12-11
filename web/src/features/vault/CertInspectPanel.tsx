import {
  CheckCircle2,
  Info,
  OctagonAlert,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";
import { useI18n, type MessageKey } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { CopyButton } from "../../components/CopyButton";

export interface CertSummary {
  subject: string;
  issuer: string;
  not_before: string;
  not_after: string;
  serial: string;
  sha256: string;
  sha1: string;
  spki_sha256_b64: string;
  spki_sha256_hex: string;
  ski?: string;
  aki?: string;
  key: string;
  signature: string;
  is_ca: boolean;
  max_path_len?: number;
  max_path_len_zero?: boolean;
  self_signed: boolean;
}

export interface CertCheck {
  id: string;
  status: "ok" | "warn" | "fail" | "info";
  args?: Record<string, string>;
}

export interface CertNameConstraints {
  permitted_dns?: string[];
  excluded_dns?: string[];
  permitted_ips?: string[];
  excluded_ips?: string[];
  permitted_emails?: string[];
  excluded_emails?: string[];
}

export interface CertInspection {
  leaf: CertSummary;
  san_dns?: string[];
  san_ips?: string[];
  san_emails?: string[];
  san_uris?: string[];
  san_other_names?: string[];
  key_usage?: string[];
  ext_key_usage?: string[];
  unknown_ext_key_usage?: string[];
  basic_constraints: string;
  name_constraints?: CertNameConstraints;
  critical_extensions?: string[];
  ct_sct_count?: number;
  pqc_readiness: string;
  cert_pem?: string;
  chain_pem?: string;
  crl_urls?: string[];
  ocsp_urls?: string[];
  aia_urls?: string[];
  chain: CertSummary[];
  checks: CertCheck[];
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
  "ocsp_online:ok": "vault.chkOcspOnlineOk",
  "ocsp_online:fail": "vault.chkOcspOnlineFail",
  "ocsp_online:warn": "vault.chkOcspOnlineWarn",
  "ocsp_online:info": "vault.chkOcspOnlineNone",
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

export function fmtTimestamp(iso: string | undefined, lang: string): { local: string; utc: string } {
  if (!iso) return { local: "-", utc: "-" };
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return { local: iso, utc: iso };
  return {
    local: d.toLocaleString(lang),
    utc: d.toISOString().replace("T", " ").slice(0, 19) + " UTC",
  };
}

export function PqcBadge({ readiness }: { readiness?: string }) {
  const { t } = useI18n();
  if (!readiness) return null;
  const cls =
    readiness === "weak"
      ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
      : readiness === "classical_rsa2048"
        ? "bg-amber-500/15 text-amber-700 dark:text-amber-300"
        : "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300";
  const labelKey: MessageKey =
    readiness === "weak"
      ? "vault.pqcWeak"
      : readiness === "classical_rsa2048"
        ? "vault.pqcRsa2048"
        : "vault.pqcStrong";
  return <span className={`px-2 py-0.5 rounded-full text-[11px] font-semibold ${cls}`}>{t(labelKey)}</span>;
}

export function CertChecksSection({
  checks,
  loading,
  onRunOnline,
}: {
  checks: CertCheck[];
  loading?: boolean;
  onRunOnline?: () => void;
}) {
  const { t } = useI18n();
  const can = useCan();
  return (
    <section aria-labelledby="cert-checks" className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 id="cert-checks" className="text-sm font-bold">
          {t("vault.chkTitle")}
        </h4>
        {onRunOnline && can("probe") && (
          <button
            type="button"
            onClick={onRunOnline}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 disabled:opacity-50 text-[11px] font-semibold cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            {t("vault.chkCrlOnlineButton")}
          </button>
        )}
      </div>
      <ul className="space-y-1.5">
        {(checks ?? []).map((c) => {
          const s = STYLE[c.status] ?? STYLE.info;
          const key = TEXT[`${c.id}:${c.status}`];
          return (
            <li key={c.id} className="flex items-start gap-2 text-xs">
              <s.Icon className={`w-4 h-4 shrink-0 ${s.cls}`} aria-hidden="true" />
              <span className="min-w-0 break-words">
                <span className="sr-only">{t(STATUS_TEXT[c.status] ?? "vault.chkStatusInfo")}: </span>
                {key ? t(key, c.args ?? {}) : c.id}
              </span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

export function CertDetailsSection({ data }: { data: CertInspection }) {
  const { t, lang } = useI18n();
  const nb = fmtTimestamp(data.leaf.not_before, lang);
  const na = fmtTimestamp(data.leaf.not_after, lang);

  const sanGroups: { label: string; items: string[] }[] = [
    { label: "DNS", items: data.san_dns ?? [] },
    { label: "IP", items: data.san_ips ?? [] },
    { label: "E-Mail", items: data.san_emails ?? [] },
    { label: "URI", items: data.san_uris ?? [] },
    { label: "UPN / AD-SID", items: data.san_other_names ?? [] },
  ].filter((g) => g.items.length > 0);

  const rows: { k: string; v?: string; copy?: string }[] = [
    { k: t("vault.detSubject"), v: data.leaf.subject },
    { k: t("vault.detIssuer"), v: data.leaf.issuer },
    { k: t("vault.detValidity"), v: `${nb.local} (${nb.utc}) – ${na.local} (${na.utc})` },
    { k: t("vault.detKey"), v: data.leaf.key },
    { k: t("vault.detSignature"), v: data.leaf.signature },
    { k: t("vault.detBasicConstraints"), v: data.basic_constraints },
    { k: t("vault.detKeyUsage"), v: [...(data.key_usage ?? []), ...(data.ext_key_usage ?? [])].join(", ") },
    { k: t("vault.detCriticalExt"), v: data.critical_extensions?.join(", ") },
    { k: t("vault.detCtScts"), v: data.ct_sct_count ? String(data.ct_sct_count) : undefined },
    { k: "SKI", v: data.leaf.ski, copy: data.leaf.ski },
    { k: "AKI", v: data.leaf.aki, copy: data.leaf.aki },
    { k: t("vault.detCrl"), v: data.crl_urls?.join(", ") },
    { k: t("vault.detOcsp"), v: data.ocsp_urls?.join(", ") },
    { k: t("vault.detAia"), v: data.aia_urls?.join(", ") },
  ];

  const nc = data.name_constraints;

  return (
    <div className="space-y-3">
      <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="text-sm font-bold">{t("vault.detTitle")}</h4>
          <PqcBadge readiness={data.pqc_readiness} />
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-[10rem_1fr] gap-x-3 gap-y-1.5 text-xs">
          {rows
            .filter((r) => r.v)
            .map((r) => (
              <div key={r.k} className="contents">
                <dt className="text-slate-500">{r.k}</dt>
                <dd className="font-mono break-all flex items-center gap-1.5">
                  <span className="min-w-0 break-all">{r.v}</span>
                  {r.copy && <CopyButton text={r.copy} />}
                </dd>
              </div>
            ))}
        </dl>
      </div>

      {sanGroups.length > 0 && (
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2">
          <div className="text-xs font-bold text-slate-600 dark:text-slate-300">{t("vault.sanDnsEntries")}</div>
          <div className="space-y-1.5">
            {sanGroups.map((g) => (
              <div key={g.label} className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-[10px] font-bold">{g.label}</span>
                {g.items.map((item) => (
                  <code key={item} className="px-2 py-0.5 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 break-all">
                    {item}
                  </code>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}

      {nc && (
        <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-1 text-xs">
          <div className="font-bold text-slate-600 dark:text-slate-300">{t("vault.detNameConstraints")}</div>
          {nc.permitted_dns?.length ? <div><span className="text-slate-500">+ DNS:</span> <code className="break-all">{nc.permitted_dns.join(", ")}</code></div> : null}
          {nc.excluded_dns?.length ? <div><span className="text-slate-500">- DNS:</span> <code className="break-all">{nc.excluded_dns.join(", ")}</code></div> : null}
          {nc.permitted_ips?.length ? <div><span className="text-slate-500">+ IP:</span> <code className="break-all">{nc.permitted_ips.join(", ")}</code></div> : null}
          {nc.excluded_ips?.length ? <div><span className="text-slate-500">- IP:</span> <code className="break-all">{nc.excluded_ips.join(", ")}</code></div> : null}
          {nc.permitted_emails?.length ? <div><span className="text-slate-500">+ E-Mail:</span> <code className="break-all">{nc.permitted_emails.join(", ")}</code></div> : null}
          {nc.excluded_emails?.length ? <div><span className="text-slate-500">- E-Mail:</span> <code className="break-all">{nc.excluded_emails.join(", ")}</code></div> : null}
        </div>
      )}
    </div>
  );
}

export function CertChainSection({ data }: { data: CertInspection }) {
  const { t, lang } = useI18n();
  const chain = data.chain ?? [];
  return (
    <div className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2">
      <h4 className="text-sm font-bold">{t("vault.chainTitle", { count: chain.length + 1 })}</h4>
      <ol className="space-y-2 text-xs">
        {[data.leaf, ...chain].map((c, i) => (
          <li
            key={c.sha256 + i}
            style={{ marginLeft: `${i * 0.75}rem` }}
            className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 space-y-1"
          >
            <div className="font-semibold break-words">{c.subject}</div>
            <div className="text-slate-500">
              {c.self_signed ? t("vault.chainRoot") : c.is_ca ? t("vault.chainIntermediate") : t("vault.chainLeaf")} ·{" "}
              <span className="font-mono">{c.key}</span> · <span className="font-mono">{c.signature}</span> ·{" "}
              {t("vault.detValidUntil", { date: fmtTimestamp(c.not_after, lang).local })}
            </div>
            <div className="text-[11px] font-mono text-slate-500 break-all">
              {[
                `SN: ${c.serial}`,
                c.ski ? `SKI: ${c.ski}` : "",
                c.aki ? `AKI: ${c.aki}` : "",
              ]
                .filter(Boolean)
                .join(" · ")}
            </div>
            <div className="flex items-start gap-1.5">
              <code className="min-w-0 break-all text-[10px]">{`SHA-256 ${c.sha256}`}</code>
              <CopyButton text={c.sha256} />
            </div>
          </li>
        ))}
      </ol>
    </div>
  );
}

export function CertPemViewer({ certPem, chainPem }: { certPem?: string; chainPem?: string }) {
  const { t } = useI18n();
  if (!certPem && !chainPem) return null;
  const full = [certPem?.trim(), chainPem?.trim()].filter(Boolean).join("\n");
  return (
    <details className="p-4 rounded-xl border border-slate-200 dark:border-slate-800 space-y-2">
      <summary className="cursor-pointer text-xs font-bold flex items-center justify-between gap-2">
        <span>{t("vault.pemViewerTitle")}</span>
      </summary>
      <div className="mt-2 space-y-2">
        <div className="flex justify-end">
          <CopyButton text={full} label={t("vault.copyPem")} />
        </div>
        <pre className="p-3 rounded-xl bg-slate-950 text-emerald-300 text-[11px] font-mono overflow-x-auto max-h-60">{full}</pre>
      </div>
    </details>
  );
}
