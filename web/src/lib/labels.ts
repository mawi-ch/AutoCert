import type { TFunction } from "../i18n";

/** Translates status and type values from the API (certificates, CAs); unknown values stay raw. */
export function statusLabel(t: TFunction, value: string): string {
  const labels: Record<string, string> = {
    pending: t("common.stPending"),
    issued: t("common.stIssued"),
    expired: t("common.stExpired"),
    revoked: t("common.stRevoked"),
    renewed: t("common.stRenewed"),
    error: t("common.stError"),
    active: t("common.stActive"),
    pending_csr: t("common.stPendingCsr"),
    locked_offline: t("common.stLockedOffline"),
    root: t("common.caRoot"),
    issuing_subca: t("common.caIssuingSub"),
    external_csr_subca: t("common.caExternalSub"),
    healthy: t("common.stHealthy"),
    warning: t("common.stWarning"),
    critical: t("common.stCritical"),
    unreachable: t("common.stUnreachable"),
    unknown: t("common.stUnknown"),
    open: t("common.stOpen"),
    resolved: t("common.stResolved"),
    public_acme: t("vault.sourcePublic"),
    internal_ca: t("vault.sourceInternal"),
    imported: t("vault.sourceImported"),
  };
  return labels[value] ?? value;
}

/** Remaining lifetime in whole days (negative = expired) and proportional warning level (<= min(21d, life/3), critical <= min(7d, life/6)). */
export function expiry(notAfter: string | undefined, now = Date.now(), notBefore?: string) {
  if (!notAfter) return { days: Infinity, level: "ok" as const };
  const endMs = Date.parse(notAfter);
  const remMs = endMs - now;
  const days = Math.floor(remMs / 86_400_000);
  let warnMs = 21 * 86_400_000;
  let critMs = 7 * 86_400_000;
  if (notBefore) {
    const startMs = Date.parse(notBefore);
    const lifeMs = endMs - startMs;
    if (Number.isFinite(lifeMs) && lifeMs > 0) {
      warnMs = Math.min(warnMs, lifeMs / 3);
      critMs = Math.min(critMs, lifeMs / 6);
    }
  }
  const level = remMs < 0 ? "expired" : remMs <= critMs ? "critical" : remMs <= warnMs ? "warn" : "ok";
  return { days, level } as const;
}

export const expiryClass = {
  expired: "text-rose-600 dark:text-rose-400 font-semibold",
  critical: "text-rose-600 dark:text-rose-400 font-semibold",
  warn: "text-amber-600 dark:text-amber-400 font-semibold",
  ok: "text-slate-500 dark:text-slate-400",
} as const;

/** "10 days left" / "expired". */
export function expiryText(t: TFunction, days: number): string {
  if (!Number.isFinite(days)) return "";
  return days < 0 ? t("common.expiredShort") : t("common.daysLeft", { days });
}
