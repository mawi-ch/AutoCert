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
import type { TabKey } from "./app/types";

/** Angemeldete Oberfläche: Seitenleiste, Kopfleiste, Inhalt und Dialoge. */
function Shell({ dark, onToggleTheme }: { dark: boolean; onToggleTheme: () => void }) {
  const { t } = useI18n();
  const { sys, activeTab, navigate, setToken, setMe } = useApp();
  const navGroups = useNavGroups();
  const [menuOpen, setMenuOpen] = useState(false);
  // "changelog": direkt beim Changelog öffnen (Versionsnummer in der Seitenleiste).
  const [helpOpen, setHelpOpen] = useState<false | "help" | "changelog">(false);

  const selectTab = useCallback(
    (tab: TabKey) => {
      navigate(tab);
      setMenuOpen(false);
      // Tastatur-/Screenreader-Nutzer landen nach dem Wechsel am Anfang des Inhalts.
      window.scrollTo({ top: 0 });
      document.getElementById("main")?.focus({ preventScroll: true });
    },
    [navigate]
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
        onOpenChangelog={() => setHelpOpen("changelog")}
      />
      <div className="flex-1 flex flex-col min-w-0">
        <Topbar
          dark={dark}
          onToggleTheme={onToggleTheme}
          onOpenMenu={() => setMenuOpen(true)}
          onOpenHelp={() => setHelpOpen("help")}
          onLogout={handleLogout}
        />
        <FirewallHintBanner />
        <main id="main" tabIndex={-1} className="p-4 sm:p-6 max-w-7xl w-full mx-auto space-y-6 focus:outline-none">
          <AppRoutes />
        </main>
      </div>
      <HelpAndChangelogModal open={!!helpOpen} showChangelog={helpOpen === "changelog"} onClose={() => setHelpOpen(false)} />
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
