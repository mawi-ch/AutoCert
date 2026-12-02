import { useI18n } from "../../i18n";
import { Award, Activity, Plus } from "lucide-react";
import { useApp } from "../../app/AppContext";

export function DashboardView() {
  const { t } = useI18n();
  const { sys, setActiveTab, tenants, selectedTenantId, summary, cas, audits } = useApp();
  const activeTenant = tenants.find((x) => x.id === selectedTenantId);
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight">
            {activeTenant ? activeTenant.name : t("dashboard.systemOverview")}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">
            {t("dashboard.activeTenant")} <code className="text-sky-500">{activeTenant?.slug}</code> ·{" "}
            {t("common.contact")} {activeTenant?.contact_email}
          </p>
        </div>
        <div className="flex gap-2.5">
          <button
            onClick={() => setActiveTab("tenants")}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-sm font-medium cursor-pointer"
          >
            <Plus className="w-4 h-4" /> {t("dashboard.newTenant")}
          </button>
          <button
            onClick={() => setActiveTab("pki")}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer shadow-lg shadow-sky-900/20"
          >
            <Award className="w-4 h-4" /> {t("dashboard.createCaCertificate")}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {t("dashboard.validCertificates")}
          </div>
          <div className="text-3xl font-extrabold mt-2 text-emerald-500 tabular-nums">
            {summary?.valid_certificates ?? 0}
          </div>
        </div>
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {t("dashboard.expiringWarning21d")}
          </div>
          <div className="text-3xl font-extrabold mt-2 text-amber-400 tabular-nums">
            {summary?.expiring_warning ?? 0}
          </div>
        </div>
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {t("dashboard.criticalMismatch")}
          </div>
          <div className="text-3xl font-extrabold mt-2 text-rose-500 tabular-nums">
            {(summary?.expiring_critical ?? 0) + (summary?.unhealthy_targets ?? 0)}
          </div>
        </div>
        <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            {t("dashboard.internalCasSubCas")}
          </div>
          <div className="text-3xl font-extrabold mt-2 text-sky-400 tabular-nums">{cas.length}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="font-semibold text-base flex items-center gap-2">
            <Activity className="w-4 h-4 text-sky-400" /> {t("dashboard.physical4PortListener")}
          </h3>
          <div className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
            <div className="py-2.5 flex items-center justify-between">
              <span>{t("dashboard.adminWebguiCliRest")}</span>
              <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                HTTPS {sys?.listeners.admin_https}
              </code>
            </div>
            <div className="py-2.5 flex items-center justify-between">
              <span>{t("dashboard.internalRfc8555Acme")}</span>
              <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-sky-400">
                HTTPS {sys?.listeners.enroll_acme_mtls}
              </code>
            </div>
            <div className="py-2.5 flex items-center justify-between">
              <span>{t("dashboard.windowsCaAdGpo")}</span>
              <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-purple-400">HTTPS :8445</code>
            </div>
            <div className="py-2.5 flex items-center justify-between">
              <span>{t("dashboard.readOnlyRfc5280")}</span>
              <code className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-emerald-400">
                HTTP {sys?.listeners.crl_ocsp_http}
              </code>
            </div>
          </div>
        </div>

        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
          <h3 className="font-semibold text-base">{t("dashboard.recentAuditEventsSha")}</h3>
          {audits.length === 0 ? (
            <p className="text-sm text-slate-500">{t("dashboard.entriesSelectedContextYet")}</p>
          ) : (
            <div className="space-y-2">
              {audits.slice(0, 5).map((a) => (
                <div
                  key={a.seq}
                  className="flex items-center justify-between text-xs p-2.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                >
                  <div>
                    <span className="font-semibold text-sky-400 mr-2">#{a.seq}</span>
                    <code className="font-semibold">{a.action}</code>
                    <span className="text-slate-400 ml-2">
                      {t("dashboard.by")} {a.actor}
                    </span>
                  </div>
                  <code className="text-slate-500">{a.entry_hash.slice(0, 12)}…</code>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
