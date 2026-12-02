import { useCallback, useEffect, useState } from "react";
import { useI18n } from "./i18n";
import { AppContext, useApp } from "./app/AppContext";
import { AppRoutes } from "./app/AppRoutes";
import { useAppState } from "./app/useAppState";
import { useNavGroups } from "./app/useNavGroups";
import { useTheme } from "./app/useTheme";
import { FirewallHintBanner } from "./components/layout/FirewallHintBanner";
import { Sidebar } from "./components/layout/Sidebar";
import { ToastStack } from "./components/layout/ToastStack";
import { Topbar } from "./components/layout/Topbar";
import { LoginView } from "./features/auth/LoginView";
import { HelpAndChangelogModal } from "./features/help/HelpAndChangelogModal";
import { QuickstartModal } from "./features/quickstart/QuickstartModal";
import type { TabKey } from "./app/types";

/** Angemeldete Oberfläche: Seitenleiste, Kopfleiste, Inhalt und Dialoge. */
function Shell({ dark, onToggleTheme }: { dark: boolean; onToggleTheme: () => void }) {
  const { t } = useI18n();
  const { me, sys, activeTab, setActiveTab, setToken, setMe, quickstartOpen, setQuickstartOpen, cas, certs, targets } = useApp();
  const navGroups = useNavGroups();
  const [menuOpen, setMenuOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);

  const selectTab = useCallback(
    (tab: TabKey) => {
      setActiveTab(tab);
      setMenuOpen(false);
      // Tastatur-/Screenreader-Nutzer landen nach dem Wechsel am Anfang des Inhalts.
      window.scrollTo({ top: 0 });
      document.getElementById("main")?.focus({ preventScroll: true });
    },
    [setActiveTab]
  );

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  function handleLogout() {
    // Token serverseitig sperren (Fire-and-forget), danach lokal aufräumen.
    const tok = sessionStorage.getItem("autocert_token");
    if (tok) {
      void fetch("/api/v1/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${tok}` } }).catch(
        () => undefined
      );
    }
    sessionStorage.clear();
    setToken("");
    setMe(null);
  }

  return (
    <div className="min-h-screen lg:flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-[60] focus:px-4 focus:py-2 focus:rounded-lg focus:bg-sky-600 focus:text-white"
      >
        {t("app.skipToContent")}
      </a>
      <Sidebar
        groups={navGroups}
        activeTab={activeTab}
        version={sys?.version || __APP_VERSION__}
        open={menuOpen}
        onSelect={selectTab}
        onClose={() => setMenuOpen(false)}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <Topbar
          dark={dark}
          onToggleTheme={onToggleTheme}
          onOpenMenu={() => setMenuOpen(true)}
          onOpenHelp={() => setHelpOpen(true)}
          onLogout={handleLogout}
        />
        <FirewallHintBanner />
        <main id="main" tabIndex={-1} className="p-4 sm:p-6 max-w-7xl w-full mx-auto space-y-6 focus:outline-none">
          <AppRoutes />
        </main>
      </div>
      <HelpAndChangelogModal open={helpOpen} onClose={() => setHelpOpen(false)} />
      <QuickstartModal
        open={quickstartOpen}
        mfaEnabled={Boolean(me?.totp_enabled)}
        casCount={cas.length}
        certsCount={certs.length}
        targetsCount={targets.length}
        onNavigate={selectTab}
        onClose={(markDone) => {
          if (markDone) localStorage.setItem("autocert_quickstart_done", "1");
          setQuickstartOpen(false);
        }}
      />
    </div>
  );
}

function Root() {
  const { token, me, toasts } = useApp();
  const { dark, toggle } = useTheme();
  return (
    <>
      {token && me ? <Shell dark={dark} onToggleTheme={toggle} /> : <LoginView />}
      <ToastStack toasts={toasts} />
    </>
  );
}

export default function App() {
  const app = useAppState();
  return (
    <AppContext.Provider value={app}>
      <Root />
    </AppContext.Provider>
  );
}
