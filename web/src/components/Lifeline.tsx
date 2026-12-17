import type { CertItem, TargetItem } from "../api";
import { useI18n } from "../i18n";
import { isLive, lifeline } from "../lib/certState";
import { expiry, expiryText } from "../lib/labels";

const fill = {
  ok: "bg-ink-faint",
  warn: "bg-amber-500",
  critical: "bg-rose-500",
  expired: "bg-rose-500",
} as const;

/**
 * The life of a certificate in one line: issued on the left, expiry on the right, the filled part is the time used.
 * The blue tick marks the planned renewal, the dots the systems it is assigned to (green rolled out, amber waiting, red failed).
 */
export function Lifeline({ cert, targets = [], caption = true }: { cert: CertItem; targets?: TargetItem[]; caption?: boolean }) {
  const { t, lang } = useI18n();
  const l = lifeline(cert);
  const e = expiry(cert.not_after, Date.now(), cert.not_before);
  const live = isLive(cert);
  const renewDate = cert.next_renewal_at && new Date(cert.next_renewal_at).toLocaleDateString(lang);
  const label = [
    live ? expiryText(t, e.days) : "",
    renewDate ? t("vault.lifelineRenew", { date: renewDate }) : "",
    targets.length ? t("vault.lifelineSystems", { count: targets.length }) : "",
  ]
    .filter(Boolean)
    .join(" · ");
  return (
    <div className={`min-w-0 ${live ? "" : "opacity-50"}`}>
      {l && (
        <div role="img" aria-label={label} className="relative h-1.5 my-1.5 rounded-full bg-inset ring-1 ring-line">
          <div className={`absolute inset-y-0 left-0 rounded-full ${live ? fill[e.level] : "bg-ink-faint"}`} style={{ width: `${l.today}%` }} />
          {live && l.renew !== undefined && (
            <span className="absolute -top-1 -bottom-1 w-0.5 rounded-full bg-accent" style={{ left: `${l.renew}%` }} />
          )}
          {live &&
            // Failed systems last, so their red dot is drawn on top.
            [...targets]
              .sort((a, b) => Number(!!a.last_deploy_status?.startsWith("error")) - Number(!!b.last_deploy_status?.startsWith("error")))
              .map((tg) => {
              const deployed = tg.deployed_cert_id === cert.id;
              const failed = tg.last_deploy_status?.startsWith("error");
              const at = deployed && tg.last_deployed_at ? l.at(Date.parse(tg.last_deployed_at)) : l.today;
              return (
                <span
                  key={tg.id}
                  title={tg.name}
                  className={`absolute top-1/2 w-2.5 h-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full ring-2 ring-surface ${
                    failed ? "bg-rose-500" : deployed ? "bg-emerald-500" : "bg-amber-400"
                  }`}
                  style={{ left: `${at}%` }}
                />
              );
            })}
        </div>
      )}
      {caption && <div className="text-xs text-ink-muted tabular-nums">{label || (cert.not_after || "").slice(0, 10)}</div>}
    </div>
  );
}
