import { useI18n } from "../../../i18n";
import { Award } from "lucide-react";
import { useApp } from "../../../app/AppContext";

/** Graphic of the 2-tier hierarchy: root (offline) → issuing sub-CA → endpoints. */
export function PkiHierarchy() {
  const { t } = useI18n();
  const { cas } = useApp();
  // Explanatory graphic only open as long as no CA exists yet.
  return (
    <details open={cas.length === 0} className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
      <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer">
        <h3 className="text-sm font-bold inline-flex items-center gap-2">
          <Award className="w-4 h-4 text-sky-500" />
          {t("pki.n2TierPkiArchitecture")}
        </h3>
        <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/15 text-sky-700 dark:text-sky-300">
          {t("pki.supportsInternalRootCa")}
        </span>
      </summary>
      <div className="overflow-x-auto">
        <svg viewBox="0 0 920 135" className="w-full min-w-[660px] h-auto select-none">
          <defs>
            <marker id="pkiArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
            </marker>
          </defs>
          <rect
            x="12"
            y="18"
            width="250"
            height="98"
            rx="12"
            className="fill-amber-50/70 dark:fill-amber-950/20 stroke-amber-500/70"
            strokeWidth="1.5"
          />
          <text x="28" y="42" className="fill-amber-900 dark:fill-amber-200 text-[12px] font-bold">
            {t("pki.n1RootCaOffline")}
          </text>
          <text x="28" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • {t("pki.autocertRootArgon2idLocked")}
          </text>
          <text x="28" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • {t("pki.externalXcaOpensslEasy")}
          </text>
          <text x="28" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
            {t("pki.signsSubCasOnly")}
          </text>

          <rect
            x="335"
            y="18"
            width="250"
            height="98"
            rx="12"
            className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500"
            strokeWidth="1.6"
          />
          <text x="351" y="42" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">
            {t("pki.n2IssuingSubCa")}
          </text>
          <text x="351" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • {t("pki.issuesTlsClientVpn")}
          </text>
          <text x="351" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • {t("pki.internalAcmeServer8444")}
          </text>
          <text x="351" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
            • {t("pki.publishesCrlOcsp8080")}
          </text>

          <rect
            x="658"
            y="18"
            width="248"
            height="98"
            rx="12"
            className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70"
            strokeWidth="1.5"
          />
          <text x="674" y="42" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">
            {t("pki.n3EndpointsServices")}
          </text>
          <text x="674" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • Firewalls, Proxmox, vCenter, NGINX
          </text>
          <text x="674" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
            • {t("pki.windowsAdComputersUsers")}
          </text>
          <text x="674" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
            • {t("pki.checkRevocationViaHttp")}
          </text>

          <line x1="262" y1="67" x2="331" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
          <line x1="585" y1="67" x2="654" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#pkiArr)" />
        </svg>
      </div>
    </details>
  );
}
