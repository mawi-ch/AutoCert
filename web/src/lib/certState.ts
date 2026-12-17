import type { CertItem, MonitoringSummary, TargetItem } from "../api/types.ts";
import type { TFunction } from "../i18n";
import { expiry } from "./labels.ts";

/** Something on "Today" that needs a person: what went wrong, where, and where to fix it. */
export interface Attention {
  kind:
    | "expired"
    | "renew_failed"
    | "expiring_manual"
    | "deploy_failed"
    | "agents_offline"
    | "endpoints_unhealthy"
    | "incidents";
  severity: "bad" | "warn";
  certId?: string;
  targetId?: string;
  name?: string;
  days?: number;
  count?: number;
  error?: string;
}

/** Current, still relevant certificate: not revoked, not replaced by a renewal. */
export const isLive = (c: CertItem) => c.status !== "revoked" && c.status !== "renewed" && !c.renewed_by_id;

// Agent mTLS certificates are rotated by the agent itself and never need a person.
const selfManaged = (c: CertItem) => c.managed_by === "agent_mtls" || c.name.startsWith("Agent mTLS: ");
// Certificates nobody renews automatically need a person in time, however short-lived they are.
const MANUAL_DAYS = 21;

/**
 * The work list of "Today". Certificates that renew on their own are deliberately missing:
 * only failures and what nobody renews automatically show up. Worst first.
 */
export function attention(
  certs: CertItem[],
  targets: TargetItem[],
  summary: Pick<MonitoringSummary, "unhealthy_targets" | "open_incidents" | "agents_offline"> | null,
  now = Date.now(),
): Attention[] {
  const out: Attention[] = [];
  for (const c of certs) {
    if (!isLive(c) || selfManaged(c)) continue;
    const e = expiry(c.not_after, now, c.not_before);
    const base = { certId: c.id, name: c.name, days: e.days };
    if (e.level === "expired") out.push({ ...base, kind: "expired", severity: "bad", error: c.last_error });
    else if (c.renewal_fail_count || c.last_error)
      out.push({ ...base, kind: "renew_failed", severity: "bad", error: c.last_error });
    else if (!c.renewable && (e.level !== "ok" || e.days <= MANUAL_DAYS))
      out.push({ ...base, kind: "expiring_manual", severity: e.level === "critical" || e.days <= 7 ? "bad" : "warn" });
  }
  for (const tg of targets) {
    if (tg.last_deploy_status !== "error") continue;
    out.push({
      kind: "deploy_failed",
      severity: "bad",
      targetId: tg.id,
      certId: tg.assigned_cert_id,
      name: tg.name,
      error: tg.last_deploy_message ?? "",
    });
  }
  if (summary?.unhealthy_targets)
    out.push({ kind: "endpoints_unhealthy", severity: "bad", count: summary.unhealthy_targets });
  if (summary?.agents_offline) out.push({ kind: "agents_offline", severity: "warn", count: summary.agents_offline });
  if (summary?.open_incidents) out.push({ kind: "incidents", severity: "warn", count: summary.open_incidents });
  // Stable sort: problems before warnings, within each the soonest expiry first.
  return out.sort(
    (a, b) =>
      Number(a.severity === "warn") - Number(b.severity === "warn") ||
      (a.days ?? Infinity) - (b.days ?? Infinity),
  );
}

/**
 * Positions on a certificate's lifeline in percent of its lifetime (issued = 0, expiry = 100).
 * Null when the validity is unknown.
 */
export function lifeline(c: Pick<CertItem, "not_before" | "not_after" | "next_renewal_at">, now = Date.now()) {
  const start = c.not_before ? Date.parse(c.not_before) : NaN;
  const end = Date.parse(c.not_after);
  // Year 1 (Go zero time) parses to a negative value: treat it as unknown.
  if (!(start > 0) || !(end > start)) return null;
  const at = (t: number) => Math.min(100, Math.max(0, ((t - start) / (end - start)) * 100));
  const renew = c.next_renewal_at ? Date.parse(c.next_renewal_at) : NaN;
  return { today: at(now), renew: Number.isFinite(renew) ? at(renew) : undefined, at };
}

/** Collapses directly repeated entries (same key) into one with a count and the time of the oldest. */
export function groupRepeats<T>(items: T[], key: (x: T) => string): { item: T; count: number; oldest: T }[] {
  const out: { item: T; count: number; oldest: T }[] = [];
  for (const it of items) {
    const last = out[out.length - 1];
    if (last && key(last.item) === key(it)) {
      last.count++;
      last.oldest = it;
    } else out.push({ item: it, count: 1, oldest: it });
  }
  return out;
}

// Specific causes first: their texts often wrap a generic one (e.g. a reload failing with "permission denied").
const hints: [ErrorHint, RegExp][] = [
  ["hostkey", /host key fingerprint mismatch|host key mismatch/i],
  ["path", /outside allowed directories|refuses (overwriting|symlink)|path must (be absolute|not contain)|target is a directory/i],
  ["command", /not in the allowed command list|reload_command is not allowed/i],
  ["reload", /(reload|test_command) failed \(rolled back\)|rollback done\): process exited/i],
  ["decrypt", /could not be decrypted/i],
  ["disk", /no space left on device|disk (is )?full|not enough space/i],
  ["dns", /no such host|could not resolve|name resolution|nxdomain|name or service not known/i],
  ["refused", /connection refused|actively refused|econnrefused/i],
  ["timeout", /i\/o timeout|timed out|deadline exceeded|no route to host/i],
  ["auth", /unauthori[sz]ed|\b40[13]\b|authentication failed|access (is )?denied|permission denied|invalid credentials|unable to authenticate/i],
  ["tls", /x509:|unknown authority|tls: |handshake failure/i],
];
export type ErrorHint = "hostkey" | "path" | "command" | "reload" | "decrypt" | "disk" | "dns" | "refused" | "timeout" | "auth" | "tls";

/** Recognizes the most frequent causes of failed connections in a technical error text. */
export function errorHint(raw: string | undefined): ErrorHint | null {
  if (!raw) return null;
  return hints.find(([, re]) => re.test(raw))?.[0] ?? null;
}

const attentionKeys = {
  expired: "dashboard.attExpired",
  renew_failed: "dashboard.attRenewFailed",
  expiring_manual: "dashboard.attExpiringManual",
  deploy_failed: "dashboard.attDeployFailed",
  agents_offline: "dashboard.attAgentsOffline",
  endpoints_unhealthy: "dashboard.attEndpoints",
  incidents: "dashboard.attIncidents",
} as const;

/** One sentence for a work list entry. */
export const attentionTitle = (t: TFunction, a: Attention) =>
  t(attentionKeys[a.kind], { name: a.name ?? "", days: a.days ?? 0, count: a.count ?? 0 });

/**
 * dNSName name constraints, RFC 5280 §4.2.1.10: "example.com" covers the name and every subdomain,
 * ".example.com" only subdomains (as Go's crypto/x509 reads it). Excluded wins; no permitted list allows all.
 * A wildcard "*.example.com" is checked like a subdomain of example.com.
 */
// The API sends unset lists as null (Go nil slices), so both lists accept null.
export function dnsAllowed(name: string, permitted?: string[] | null, excluded?: string[] | null) {
  const n = name.trim().toLowerCase().replace(/^\*\./, "x.").replace(/\.$/, "");
  const within = (raw: string) => {
    const c = raw.toLowerCase();
    return c.startsWith(".") ? n.endsWith(c) : n === c || n.endsWith("." + c);
  };
  if ((excluded ?? []).some(within)) return false;
  return !permitted?.length || permitted.some(within);
}

/** "a.example, b.example" -> unique, trimmed names. */
export const splitNames = (raw: string) =>
  raw
    .split(",")
    .map((s) => s.trim())
    .filter((s, i, all) => s && all.indexOf(s) === i);
