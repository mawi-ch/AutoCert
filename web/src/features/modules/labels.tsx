import { BadgeCheck, ShieldAlert } from "lucide-react";
import { useI18n } from "../../i18n";
import type { ModuleKind, ModuleStatus } from "./types";

/** Display order of the module categories. */
export const CATEGORY_ORDER = [
  "firewall",
  "loadbalancer",
  "network",
  "hypervisor",
  "server",
  "storage",
  "cloud",
  "devops",
  "webserver",
  "ch_dach",
  "global",
  "other",
];

/** Labels for module kinds, categories and states in the UI language. */
export function useModuleLabels() {
  const { t } = useI18n();
  const categories: Record<string, string> = {
    firewall: t("system.modCatFirewall"),
    loadbalancer: t("system.modCatLoadbalancer"),
    network: t("system.modCatNetwork"),
    hypervisor: t("system.modCatHypervisor"),
    server: t("system.modCatServer"),
    storage: t("system.modCatStorage"),
    cloud: t("system.modCatCloud"),
    devops: t("system.modCatDevops"),
    webserver: t("system.modCatWebserver"),
    ch_dach: t("system.modCatChDach"),
    global: t("system.modCatGlobal"),
    other: t("system.modCatOther"),
  };
  const status: Record<ModuleStatus, { label: string; cls: string }> = {
    inactive: { label: t("system.modStatusInactive"), cls: "bg-slate-500/15 text-slate-700 dark:text-slate-300" },
    active: { label: t("system.modStatusActive"), cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" },
    update_pending: { label: t("system.modStatusUpdate"), cls: "bg-amber-500/15 text-amber-800 dark:text-amber-300" },
  };
  return {
    category: (c: string) => categories[c] ?? c,
    kind: (k: ModuleKind) => (k === "dns" ? t("system.modKindDns") : t("system.modKindTarget")),
    status,
  };
}

export const pill = "inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap";

/** Signature badge: signed by a trusted key or not signed. */
export function SignatureBadge({ signedBy }: { signedBy?: string }) {
  const { t } = useI18n();
  return signedBy ? (
    <span className={`${pill} bg-emerald-500/15 text-emerald-700 dark:text-emerald-300`}>
      <BadgeCheck className="w-3 h-3" aria-hidden="true" /> {t("system.modSignedBy", { name: signedBy })}
    </span>
  ) : (
    <span className={`${pill} bg-amber-500/15 text-amber-800 dark:text-amber-300`}>
      <ShieldAlert className="w-3 h-3" aria-hidden="true" /> {t("system.modUnsigned")}
    </span>
  );
}

export const card = "p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800";
export const input =
  "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm";
export const btn =
  "inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-semibold cursor-pointer disabled:opacity-40";
