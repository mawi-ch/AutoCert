import { HelpCircle, LogOut, Menu, Moon, RefreshCw, Search, Sun, Unlock, UserCheck } from "lucide-react";
import { nextLang, useI18n } from "../../i18n";
import { useApp } from "../../app/AppContext";
import { NewMenu } from "../NewCertificateMenu";

interface TopbarProps {
  dark: boolean;
  onToggleTheme: () => void;
  onOpenMenu: () => void;
  onOpenHelp: () => void;
  onOpenSearch: () => void;
  onLogout: () => void;
}

const chip = "inline-flex items-center gap-1.5 whitespace-nowrap px-2.5 py-1 rounded-full text-xs font-medium border";
const iconBtn = "inline-flex items-center justify-center h-8 min-w-8 px-2 rounded-lg text-ink-muted hover:text-ink hover:bg-raised cursor-pointer";

export function Topbar({ dark, onToggleTheme, onOpenMenu, onOpenHelp, onOpenSearch, onLogout }: TopbarProps) {
  const { t, lang, setLang } = useI18n();
  const { me, sys, tenants, selectedTenantId, token, handleSelectTenant, loadTenantScopedData, navigate } = useApp();

  return (
    <header className="sticky top-0 z-20 border-b border-line bg-canvas/90 backdrop-blur-md px-3 sm:px-6 h-14 flex items-center justify-between gap-3">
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
          <span className="hidden sm:inline text-xs font-medium text-ink-faint">
            {t("app.tenant")}
          </span>
          <select
            value={selectedTenantId}
            onChange={(e) => handleSelectTenant(e.target.value)}
            aria-label={t("app.tenant")}
            className="min-w-0 w-40 sm:w-60 truncate h-8 px-2.5 rounded-lg bg-surface text-ink border border-line-strong text-sm font-medium focus:outline-none focus:border-accent-ink"
          >
            {tenants.map((tn) => (
              <option key={tn.id} value={tn.id}>
                {tn.name} ({tn.slug})
              </option>
            ))}
          </select>
        </label>

        {/* Only the warning state belongs in the top bar; storage and encryption are under System. */}
        {sys && !sys.db_encryption_enabled && (
          <span className="hidden xl:block">
            <span
              className={`${chip} font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border-amber-400/50`}
            >
              <Unlock className="w-3.5 h-3.5" aria-hidden="true" /> {t("app.dbPlaintextV0")}
            </span>
          </span>
        )}
      </div>

      <div className="flex items-center gap-1 shrink-0">
        {/* Small screens: the page actions and the menu cover the same ways. */}
        <span className="hidden md:inline mr-2">
          <NewMenu />
        </span>
        <button
          type="button"
          onClick={onOpenSearch}
          title={t("app.searchShortcut")}
          aria-label={t("app.searchTitle")}
          aria-keyshortcuts="Control+K Meta+K"
          className={iconBtn}
        >
          <Search className="w-4 h-4" aria-hidden="true" />
        </button>
        <button
          onClick={onOpenHelp}
          title={t("app.helpChangelog")}
          aria-label={t("app.helpChangelog")}
          className={`${iconBtn} gap-1.5 text-xs font-medium`}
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
          onClick={() => setLang(nextLang(lang))}
          aria-label={t("app.switchLanguage")}
          title={t("app.switchLanguage")}
          className={`${iconBtn} text-xs font-semibold`}
        >
          {lang.toUpperCase()}
        </button>
        <button
          onClick={onToggleTheme}
          aria-label={t("app.toggleTheme")}
          title={t("app.toggleTheme")}
          className={iconBtn}
        >
          {dark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
        </button>
        <div className="hidden sm:block h-5 w-px bg-line mx-1" aria-hidden="true" />
        {/* Account & MFA is reached via your own name (formerly a separate menu item). */}
        <button
          type="button"
          onClick={() => navigate("account")}
          title={t("app.accountMfa")}
          aria-label={t("app.accountMfa")}
          className={`${iconBtn} gap-1.5 text-xs font-medium`}
        >
          <UserCheck className="w-4 h-4" aria-hidden="true" />
          <span className="hidden xl:inline max-w-[8rem] truncate">{me?.username}</span>
        </button>
        <button
          onClick={onLogout}
          title={t("app.signOut")}
          aria-label={t("app.signOut")}
          className={`${iconBtn} gap-1.5 text-xs font-medium hover:text-rose-600 dark:hover:text-rose-300`}
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="hidden xl:inline">{t("app.signOut")}</span>
        </button>
      </div>
    </header>
  );
}
