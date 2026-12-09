import { Plus, Trash2 } from "lucide-react";
import { useI18n } from "../../i18n";
import { plainInputProps } from "../../lib/noAutofill";

type Zone = { zone: string; server: string };

const input = "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono";

/** DNS server per zone (split DNS): applies to dns-01 of the internal ACME, CAA, propagation and DNS checks. */
export function DnsZoneServers({ value, onChange }: { value: Zone[]; onChange: (v: Zone[]) => void }) {
  const { t } = useI18n();
  const set = (i: number, patch: Partial<Zone>) => onChange(value.map((z, j) => (j === i ? { ...z, ...patch } : z)));
  return (
    <fieldset className="space-y-2 text-xs">
      <legend className="font-medium mb-1">{t("system.dnsZoneServers")}</legend>
      <p className="text-slate-500">{t("system.dnsZoneServersHelp")}</p>
      {value.map((z, i) => (
        <div key={i} className="flex flex-wrap sm:flex-nowrap gap-2 items-center">
          <input
            value={z.zone}
            onChange={(e) => set(i, { zone: e.target.value })}
            required
            aria-label={t("system.dnsZone")}
            placeholder={t("system.dnsZonePlaceholder")}
            {...plainInputProps}
            className={`${input} flex-1 basis-40`}
          />
          <input
            value={z.server}
            onChange={(e) => set(i, { server: e.target.value })}
            required
            aria-label={t("system.dnsZoneServer")}
            placeholder={t("system.dnsZoneServerPlaceholder")}
            {...plainInputProps}
            className={`${input} flex-1 basis-40`}
          />
          <button
            type="button"
            onClick={() => onChange(value.filter((_, j) => j !== i))}
            aria-label={t("system.dnsZoneRemove", { zone: z.zone })}
            className="shrink-0 p-2 rounded-lg text-rose-700 dark:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
          >
            <Trash2 className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      ))}
      <button
        type="button"
        onClick={() => onChange([...value, { zone: "", server: "" }])}
        disabled={value.length >= 50}
        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-40 cursor-pointer"
      >
        <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.dnsZoneAdd")}
      </button>
    </fieldset>
  );
}
