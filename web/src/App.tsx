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
import { CommandPalette } from "./components/CommandPalette";
import type { TabKey } from "./app/types";

// Manual chapter (file name in docs/) for the active page: the "?" opens the matching help directly.
const HELP_CHAPTER: Partial<Record<TabKey, string>> = {
  dashboard: "01-introduction-and-network.md",
  vault: "03-public-certificates-and-dns.md",
  public_acme: "03-public-certificates-and-dns.md",
  pki: "04-internal-pki-acme-and-crl.md",
  client_access: "04-internal-pki-acme-and-crl.md",
  targets: "05-target-connectors-and-agent.md",
  monitoring: "06-monitoring-and-operations.md",
  modules: "08-extension-modules.md",
  system: "02-installation-and-hardening.md",
  wizard: "02-installation-and-hardening.md",
};

/** Signed-in interface: sidebar, top bar, content and dialogs. */
function Shell({ dark, onToggleTheme }: { dark: boolean; onToggleTheme: () => void }) {
  const { t } = useI18n();
  const { sys, activeTab, navigate, setToken, setMe } = useApp();
  const navGroups = useNavGroups();
  const [menuOpen, setMenuOpen] = useState(false);
  // Open chapter; "changelog" via the version number in the sidebar, "" = last shown.
  const [helpOpen, setHelpOpen] = useState<false | string>(false);
  const [searchOpen, setSearchOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const selectTab = useCallback(
    (tab: TabKey) => {
      navigate(tab);
      setMenuOpen(false);
      // Keyboard/screen reader users land at the start of the content after switching.
      window.scrollTo({ top: 0 });
      document.getElementById("main")?.focus({ preventScroll: true });
    },
    [navigate],
  );

  useEffect(() => {
    if (!menuOpen) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setMenuOpen(false);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [menuOpen]);

  function handleLogout() {
    // Revoke the token on the server (fire and forget), then clean up locally.
    const tok = sessionStorage.getItem("autocert_token");
    if (tok) {
      void fetch("/api/v1/auth/logout", {
        method: "POST",
        headers: { Authorization: `Bearer ${tok}` },
      }).catch(() => undefined);
    }
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith("autocert_")) sessionStorage.removeItem(k);
    }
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
          onOpenSearch={() => setSearchOpen(true)}
          onOpenHelp={() => setHelpOpen(HELP_CHAPTER[activeTab] ?? "")}
          onLogout={handleLogout}
        />
        <FirewallHintBanner />
        <main id="main" tabIndex={-1} className="p-4 sm:p-6 max-w-7xl w-full mx-auto space-y-6 focus:outline-none">
          <AppRoutes />
        </main>
      </div>
      {searchOpen && <CommandPalette groups={navGroups} onClose={() => setSearchOpen(false)} />}
      <HelpAndChangelogModal
        open={helpOpen !== false}
        initialChapter={helpOpen || undefined}
        onClose={() => setHelpOpen(false)}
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
