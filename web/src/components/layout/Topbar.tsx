import { Compass, Database, HelpCircle, LogOut, Lock, Menu, Moon, RefreshCw, Sun, Unlock } from "lucide-react";
import { useI18n } from "../../i18n";
import { useApp } from "../../app/AppContext";

interface TopbarProps {
  dark: boolean;
  onToggleTheme: () => void;
  onOpenMenu: () => void;
  onOpenHelp: () => void;
  onLogout: () => void;
}

const chip = "inline-flex items-center gap-1.5 whitespace-nowrap px-2.5 py-1 rounded-full text-xs font-medium border";
const iconBtn =
  "p-2 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer";
const labelBtn =
  "inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-xl border text-xs font-semibold cursor-pointer whitespace-nowrap";

export function Topbar({ dark, onToggleTheme, onOpenMenu, onOpenHelp, onLogout }: TopbarProps) {
  const { t, lang, setLang } = useI18n();
  const { me, sys, tenants, selectedTenantId, token, handleSelectTenant, loadTenantScopedData, setQuickstartOpen } = useApp();

  return (
    <header className="sticky top-0 z-20 border-b border-slate-200 dark:border-slate-800/80 bg-white/90 dark:bg-slate-900/80 backdrop-blur-md px-3 sm:px-6 py-2.5 flex items-center justify-between gap-3">
      <div className="flex items-center gap-2 sm:gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMenu}
          aria-label={t("app.openMenu")}
          aria-controls="app-sidebar"
          className={`lg:hidden ${iconBtn}`}
        >
          <Menu className="w-4 h-4" />
        </button>

        <label className="flex items-center gap-2 min-w-0">
          <span className="hidden sm:inline text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {t("app.tenant")}
          </span>
          <select
            value={selectedTenantId}
            onChange={(e) => handleSelectTenant(e.target.value)}
            aria-label={t("app.tenant")}
            className="min-w-0 w-40 sm:w-56 truncate px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm font-medium focus:outline-none focus:border-sky-500"
          >
            {tenants.map((tn) => (
              <option key={tn.id} value={tn.id}>
                {tn.name} ({tn.slug})
              </option>
            ))}
          </select>
        </label>

        <div className="hidden xl:flex items-center gap-2">
          {(sys?.postgres_connected || sys?.storage_backend === "sqlite") && (
            <span className={`${chip} bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30`}>
              <Database className="w-3.5 h-3.5" aria-hidden="true" />
              {sys?.postgres_connected ? "PostgreSQL" : "SQLite"}
            </span>
          )}
          {sys?.db_encryption_enabled ? (
            <span className={`${chip} bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30`}>
              <Lock className="w-3.5 h-3.5" aria-hidden="true" /> AES-256-GCM
            </span>
          ) : (
            <span className={`${chip} font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border-amber-400/50`}>
              <Unlock className="w-3.5 h-3.5" aria-hidden="true" /> {t("app.dbPlaintextV0")}
            </span>
          )}
        </div>
      </div>

      <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
        <button
          onClick={() => setQuickstartOpen(true)}
          title="Quickstart"
          aria-label="Quickstart"
          className={`${labelBtn} border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 hover:bg-emerald-500/20`}
        >
          <Compass className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden xl:inline">Quickstart</span>
        </button>
        <button
          onClick={onOpenHelp}
          title={t("app.helpChangelog")}
          aria-label={t("app.helpChangelog")}
          className={`${labelBtn} border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300 hover:bg-sky-500/20`}
        >
          <HelpCircle className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden xl:inline">{t("app.helpChangelog")}</span>
        </button>
        <button
          onClick={() => loadTenantScopedData(selectedTenantId, token)}
          title={t("app.refreshData")}
          aria-label={t("app.refreshData")}
          className={`hidden sm:inline-flex ${iconBtn}`}
        >
          <RefreshCw className="w-4 h-4" />
        </button>
        <button
          onClick={() => setLang(lang === "de" ? "en" : "de")}
          aria-label={t("app.switchLanguage")}
          title={t("app.switchLanguage")}
          className="px-2.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-800 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
        >
          {lang.toUpperCase()}
        </button>
        <button
          onClick={onToggleTheme}
          aria-label={t("app.toggleTheme")}
          title={t("app.toggleTheme")}
          className={iconBtn}
        >
          {dark ? <Sun className="w-4 h-4 text-amber-300" /> : <Moon className="w-4 h-4 text-slate-700" />}
        </button>
        <div className="hidden sm:block h-5 w-px bg-slate-200 dark:bg-slate-800 mx-1" aria-hidden="true" />
        <span className="hidden xl:inline text-xs font-medium text-slate-600 dark:text-slate-300 max-w-[8rem] truncate">
          {me?.username}
        </span>
        <button
          onClick={onLogout}
          title={t("app.signOut")}
          aria-label={t("app.signOut")}
          className="inline-flex items-center gap-1.5 px-2.5 sm:px-3 py-1.5 rounded-xl bg-slate-200/70 dark:bg-slate-800 hover:bg-rose-500/20 hover:text-rose-500 dark:hover:text-rose-300 text-xs font-semibold transition cursor-pointer whitespace-nowrap"
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden xl:inline">{t("app.signOut")}</span>
        </button>
      </div>
    </header>
  );
}
