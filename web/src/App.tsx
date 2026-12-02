import React, { useEffect, useState, useCallback } from "react";
import { useI18n } from "./i18n";
import {
  Shield,
  LayoutDashboard,
  Building2,
  Award,
  ServerCog,
  Activity,
  UserCheck,
  Database,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Lock,
  Unlock,
  RefreshCw,
  LogOut,
  Sun,
  Moon,
  Sparkles,
  Globe,
  FileKey2,
  HelpCircle,
  Network,
  Laptop,
  Users,
  Compass,
} from "lucide-react";
import PublicAcmeView from "./features/public-acme/PublicAcmeView";
import VaultAndCrlView from "./features/vault/VaultAndCrlView";
import { TargetsAndAgentsView } from "./features/targets/TargetsAndAgentsView";
import { MonitoringAndSsoView } from "./features/monitoring/MonitoringAndSsoView";
import { FirewallMatrixView } from "./features/firewall/FirewallMatrixView";
import { AdEnrollmentView } from "./features/ad-enrollment/AdEnrollmentView";
import { UsersAndRbacView } from "./features/users/UsersAndRbacView";
import { HelpAndChangelogModal } from "./features/help/HelpAndChangelogModal";
import { QuickstartModal } from "./features/quickstart/QuickstartModal";
import { apiRequest } from "./api";
import { TabKey } from "./app/types";
import { useAppState } from "./app/useAppState";
import { AppContext } from "./app/AppContext";
import { DashboardView } from "./features/dashboard/DashboardView";
import { TenantsView } from "./features/tenants/TenantsView";
import { PkiView } from "./features/pki/PkiView";
import { AccountView } from "./features/account/AccountView";
import { SystemView } from "./features/system/SystemView";

export default function App() {
  const { t, lang, setLang } = useI18n();
  const app = useAppState();
  const {
    token,
    setToken,
    me,
    setMe,
    sys,
    activeTab,
    setActiveTab,
    quickstartOpen,
    setQuickstartOpen,
    fwHint,
    setFwHint,
    notifyFirewallChange,
    busy,
    setBusy,
    toasts,
    loginError,
    setLoginError,
    tenants,
    selectedTenantId,
    cas,
    certs,
    targets,
    sysSettings,
    pushToast,
    loadTenantScopedData,
    handleSelectTenant,
  } = app;
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("autocert_theme");
    return saved ? saved === "dark" : true;
  });
  const [helpOpen, setHelpOpen] = useState<boolean>(false);
  const acknowledgeFirewallHint = useCallback(() => {
    localStorage.removeItem("autocert_fw_ack_reason");
    setFwHint(null);
  }, []);
  // Login state
  const [loginUser, setLoginUser] = useState("admin");
  const [loginPass, setLoginPass] = useState("");
  const [loginTotp, setLoginTotp] = useState("");
  // Forms: Live Probe
  const [probeHost, setProbeHost] = useState("github.com");
  const [probePort, setProbePort] = useState(443);
  const [probeProto, setProbeProto] = useState("https");
  const [probeOut, setProbeOut] = useState<Record<string, unknown> | null>(null);
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("autocert_theme", dark ? "dark" : "light");
  }, [dark]);
  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginError("");
    setBusy(true);
    try {
      const res = await apiRequest<{ token: string }>("/api/v1/auth/login", {
        method: "POST",
        body: { username: loginUser, password: loginPass, totp_code: loginTotp },
      });
      sessionStorage.setItem("autocert_token", res.token);
      setLoginPass("");
      setLoginTotp("");
      setToken(res.token);
      pushToast("ok", t("login.successfullySignedAutocert"));
    } catch (err) {
      setLoginError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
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
  async function handleRunProbe(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const out = await apiRequest<Record<string, unknown>>("/api/v1/monitoring/probe", {
        method: "POST",
        body: { host: probeHost, port: Number(probePort), protocol: probeProto },
      });
      setProbeOut(out);
      pushToast("ok", t("common.liveTlsCheckCompleted", { probeHost, probePort }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  // ===========================================================================
  // LOGIN VIEW
  // ===========================================================================
  if (!token || !me) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6 bg-slate-950 text-slate-100 relative overflow-hidden">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-sky-900/25 via-slate-950 to-slate-950 pointer-events-none" />
        <div className="w-full max-w-md relative z-10 bg-slate-900/90 backdrop-blur-xl border border-slate-800 rounded-2xl shadow-2xl p-8">
          <div className="flex items-center justify-between mb-6">
            <div className="flex items-center gap-3">
              <div className="w-11 h-11 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-400">
                <Shield className="w-6 h-6" />
              </div>
              <div>
                <h1 className="text-xl font-bold tracking-tight text-white">AutoCert</h1>
                <p className="text-xs text-slate-400">{t("login.enterprisePkiAcmeAutomation")}</p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => setLang(lang === "de" ? "en" : "de")}
                className="px-2 py-1 text-xs font-semibold rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 cursor-pointer"
              >
                {lang.toUpperCase()}
              </button>
              <span className="px-2.5 py-1 text-xs font-semibold rounded-full bg-amber-500/25 text-amber-200 border border-amber-400/40">
                v0.9.4-alpha
              </span>
            </div>
          </div>

          {loginError && (
            <div className="mb-5 p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300 text-sm flex items-start gap-2.5">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{loginError}</span>
            </div>
          )}

          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("login.usernameUpn")}</label>
              <input
                value={loginUser}
                onChange={(e) => setLoginUser(e.target.value)}
                required
                autoFocus
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">{t("login.password")}</label>
              <input
                type="password"
                value={loginPass}
                onChange={(e) => setLoginPass(e.target.value)}
                required
                placeholder="••••••••••••"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white focus:outline-none focus:border-sky-500"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1.5">
                {t("login.authenticatorTotpCode")} <span className="text-slate-500">{t("login.ifEnabled")}</span>
              </label>
              <input
                value={loginTotp}
                onChange={(e) => setLoginTotp(e.target.value)}
                maxLength={6}
                placeholder="123456"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-white tracking-widest focus:outline-none focus:border-sky-500"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 px-4 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm transition cursor-pointer shadow-lg shadow-sky-900/30"
            >
              {busy ? t("login.signingIn") : t("login.signSecurely")}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
            <span>{t("login.isolatedListeners8443")}</span>
            <span>{t("login.postgresql17RlsReady")}</span>
          </div>
        </div>
      </div>
    );
  }
  const navGroups: {
    title: string;
    items: { id: TabKey; label: string; icon: React.ReactNode; badge?: string; alert?: boolean }[];
  }[] = [
    {
      title: t("app.overview"),
      items: [{ id: "dashboard", label: t("app.dashboardStatus"), icon: <LayoutDashboard className="w-4 h-4" /> }],
    },
    {
      title: t("app.certificatesPki"),
      items: [
        {
          id: "public_acme",
          label: t("common.publicSslDns"),
          icon: <Globe className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.public_acme_enabled ? t("app.off") : "DNS-01",
        },
        {
          id: "pki",
          label: t("common.internalCa"),
          icon: <Award className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.internal_pki_enabled ? t("app.off") : String(cas.length),
        },
        {
          id: "ad_enroll",
          label: t("common.windowsAdGpo"),
          icon: <Laptop className="w-4 h-4" />,
          badge: sysSettings && !sysSettings.win_ca_enabled ? t("app.off") : sysSettings?.win_ca_listen_addr || ":8445",
        },
        {
          id: "vault",
          label: t("app.vaultPfxCrl"),
          icon: <FileKey2 className="w-4 h-4" />,
          badge: String(certs.length),
        },
      ],
    },
    {
      title: t("app.infrastructureNet"),
      items: [
        { id: "targets", label: t("common.rolloutAgents"), icon: <ServerCog className="w-4 h-4" /> },
        { id: "monitoring", label: t("common.monitoringSso"), icon: <Activity className="w-4 h-4" /> },
        {
          id: "firewall",
          label: t("common.firewallMatrix"),
          icon: <Network className="w-4 h-4" />,
          badge: fwHint ? t("app.review") : undefined,
          alert: Boolean(fwHint),
        },
      ],
    },
    {
      title: "System",
      items: [
        {
          id: "tenants",
          label: t("app.tenants"),
          icon: <Building2 className="w-4 h-4" />,
          badge: String(tenants.length),
        },
        { id: "users", label: t("app.usersRbac"), icon: <Users className="w-4 h-4" /> },
        {
          id: "account",
          label: t("app.accountMfa"),
          icon: <UserCheck className="w-4 h-4" />,
          badge: me.totp_enabled ? "MFA" : undefined,
        },
        { id: "system", label: t("app.systemAudit"), icon: <Database className="w-4 h-4" /> },
      ],
    },
  ];
  const navItems = navGroups.flatMap((g) => g.items);

  return (
    <AppContext.Provider value={app}>
      <div className="min-h-screen flex bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
        {/* Toast Notifications */}
        <div className="fixed top-4 right-4 z-50 space-y-2.5 max-w-md">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`flex items-start gap-3 px-4 py-3 rounded-xl shadow-xl border text-sm font-medium backdrop-blur-md ${
                t.kind === "ok"
                  ? "bg-emerald-950/90 border-emerald-500/40 text-emerald-200"
                  : "bg-rose-950/90 border-rose-500/40 text-rose-200"
              }`}
            >
              {t.kind === "ok" ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : (
                <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              )}
              <span>{t.text}</span>
            </div>
          ))}
        </div>

        {/* Sidebar */}
        <aside className="w-72 shrink-0 border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-slate-900/70 flex flex-col justify-between p-4">
          <div>
            <div className="flex items-center justify-between px-2 py-2 mb-6">
              <div className="flex items-center gap-2.5">
                <div className="w-9 h-9 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-500 dark:text-sky-400">
                  <Shield className="w-5 h-5" />
                </div>
                <div>
                  <div className="font-bold tracking-tight text-base">AutoCert</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">{t("app.zeroInboundPkiSuite")}</div>
                </div>
              </div>
              <span className="px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50">
                {sys?.version || "0.9.0-alpha"}
              </span>
            </div>

            <nav className="space-y-4">
              {navGroups.map((grp) => (
                <div key={grp.title}>
                  <div className="px-3 mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                    {grp.title}
                  </div>
                  <div className="space-y-0.5">
                    {grp.items.map((item) => {
                      const active = activeTab === item.id;
                      return (
                        <button
                          key={item.id}
                          onClick={() => setActiveTab(item.id)}
                          className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-sm font-medium transition cursor-pointer ${
                            active
                              ? "bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30"
                              : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent"
                          }`}
                        >
                          <span className="flex items-center gap-2.5 min-w-0">
                            <span className="shrink-0">{item.icon}</span>
                            <span className="truncate">{item.label}</span>
                          </span>
                          {item.badge && (
                            <span
                              className={`shrink-0 ml-2 px-2 py-0.5 text-[11px] rounded-full font-semibold ${
                                item.alert
                                  ? "bg-amber-500 text-slate-950 animate-pulse"
                                  : "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                              }`}
                            >
                              {item.badge}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </nav>
          </div>

          {/* Alpha Roadmap Box */}
          <div className="p-3.5 rounded-xl bg-slate-100 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs space-y-1.5">
            <div className="flex items-center gap-1.5 font-semibold text-sky-600 dark:text-sky-400">
              <Sparkles className="w-3.5 h-3.5" />
              <span>{t("app.systemStatus")}</span>
            </div>
            <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
              {t("app.activeVersion")} <strong>{sys?.version || "0.9.0-alpha"}</strong>
              <br />
              {t("app.n4PortIsolationActive")}
            </p>
          </div>
        </aside>

        {/* Main Column */}
        <div className="flex-1 flex flex-col min-w-0">
          {/* Topbar */}
          <header className="h-16 border-b border-slate-200 dark:border-slate-800/80 bg-white/80 dark:bg-slate-900/60 backdrop-blur-md px-6 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                {t("app.tenant")}
              </span>
              <select
                value={selectedTenantId}
                onChange={(e) => handleSelectTenant(e.target.value)}
                className="px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm font-medium focus:outline-none focus:border-sky-500"
              >
                {tenants.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name} ({t.slug})
                  </option>
                ))}
              </select>

              {sys?.postgres_connected ? (
                <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border border-emerald-500/30">
                  <Database className="w-3.5 h-3.5" /> PostgreSQL 17
                </span>
              ) : sys?.storage_backend === "sqlite" ? (
                <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border border-emerald-500/30">
                  <Database className="w-3.5 h-3.5" /> SQLite (WAL)
                </span>
              ) : null}

              {sys?.db_encryption_enabled ? (
                <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30">
                  <Lock className="w-3.5 h-3.5" /> DB: AES-256-GCM
                </span>
              ) : (
                <span className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50">
                  <Unlock className="w-3.5 h-3.5" /> {t("app.dbPlaintextV0")}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setQuickstartOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 text-xs font-semibold hover:bg-emerald-500/20 cursor-pointer"
              >
                <Compass className="w-3.5 h-3.5" /> Quickstart
              </button>
              <button
                onClick={() => setHelpOpen(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300 text-xs font-semibold hover:bg-sky-500/20 cursor-pointer"
              >
                <HelpCircle className="w-3.5 h-3.5" /> {t("app.helpChangelog")}
              </button>
              <button
                onClick={() => loadTenantScopedData(selectedTenantId, token)}
                title={t("app.refreshData")}
                className="p-2 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                <RefreshCw className="w-4 h-4" />
              </button>
              <button
                onClick={() => setLang(lang === "de" ? "en" : "de")}
                className="px-2.5 py-1.5 rounded-xl border border-slate-200 dark:border-slate-800 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                {lang.toUpperCase()}
              </button>
              <button
                onClick={() => setDark(!dark)}
                className="p-2 rounded-xl border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
              >
                {dark ? <Sun className="w-4 h-4 text-amber-300" /> : <Moon className="w-4 h-4 text-slate-700" />}
              </button>
              <div className="h-5 w-px bg-slate-200 dark:bg-slate-800 mx-1" />
              <span className="text-xs font-medium text-slate-600 dark:text-slate-300 hidden sm:inline">
                {me.username}
              </span>
              <button
                onClick={handleLogout}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-200/70 dark:bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 text-xs font-semibold transition cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" /> {t("app.signOut")}
              </button>
            </div>
          </header>

          {/* Firewall-Änderungshinweis (Bestätigung erforderlich) */}
          {fwHint && (
            <div className="mx-6 mt-4 p-3.5 rounded-xl bg-amber-100 dark:bg-amber-950/70 border-2 border-amber-500 text-slate-900 dark:text-amber-100 flex flex-wrap items-center justify-between gap-3 text-xs shadow-sm">
              <div className="flex items-center gap-2.5">
                <Network className="w-4 h-4 text-amber-700 dark:text-amber-300 shrink-0" />
                <span>
                  <strong>{t("app.firewallMatrixReviewRequired")}</strong>{" "}
                  {t("app.systemChangePleaseReview", { fwHint })}
                </span>
              </div>
              <div className="flex items-center gap-2">
                {activeTab !== "firewall" && (
                  <button
                    onClick={() => setActiveTab("firewall")}
                    className="px-3 py-1.5 rounded-lg bg-slate-900 dark:bg-slate-800 hover:bg-slate-800 text-white font-semibold cursor-pointer"
                  >
                    {t("app.openFirewallMatrix")}
                  </button>
                )}
                <button
                  onClick={acknowledgeFirewallHint}
                  className="px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white font-semibold cursor-pointer"
                >
                  {t("app.acknowledge")}
                </button>
              </div>
            </div>
          )}

          {/* Page Content */}
          <main className="p-6 max-w-7xl w-full mx-auto space-y-6">
            {/* ==================== TAB 1: DASHBOARD ==================== */}
            {activeTab === "public_acme" && (
              <PublicAcmeView
                tenantId={selectedTenantId}

                onChanged={() => {
                  notifyFirewallChange(t("app.publicAcmeDns01"));
                  return loadTenantScopedData(selectedTenantId, token);
                }}
                pushToast={pushToast}
              />
            )}

            {activeTab === "vault" && (
              <VaultAndCrlView
                tenantId={selectedTenantId}

                cas={cas}
                certs={certs}
                onChanged={() => {
                  notifyFirewallChange(t("app.vaultCrlPublisher"));
                  return loadTenantScopedData(selectedTenantId, token);
                }}
                pushToast={pushToast}
              />
            )}

            {activeTab === "dashboard" && <DashboardView />}

            {/* ==================== TAB 2: TENANTS ==================== */}
            {activeTab === "tenants" && <TenantsView />}

            {/* ==================== TAB 3: PKI & CERTS ==================== */}
            {activeTab === "pki" && <PkiView />}

            {/* ==================== TAB 4: TARGETS, AGENTS & LIVE SCANNER ==================== */}
            {activeTab === "targets" && (
              <TargetsAndAgentsView
                tenantId={selectedTenantId}

                certs={certs}
                cas={cas}
                targets={targets}
                onRefresh={async () => {
                  await loadTenantScopedData(selectedTenantId, token);
                }}
                onFirewallChange={notifyFirewallChange}
                pushToast={pushToast}
              />
            )}

            {/* ==================== TAB 5: MONITORING, ALERTS & SSO ==================== */}
            {activeTab === "monitoring" && (
              <MonitoringAndSsoView
                tenantId={selectedTenantId}

                isSuperAdmin={me.global_role === "GlobalSuperAdmin"}
                tenants={tenants}
                certs={certs}
                onRefresh={async () => {
                  await loadTenantScopedData(selectedTenantId, token);
                }}
                onFirewallChange={notifyFirewallChange}
                pushToast={pushToast}
              />
            )}

            {/* ==================== TAB 6: NETZWERK & FIREWALL-MATRIX ==================== */}
            {activeTab === "firewall" && <FirewallMatrixView tenantId={selectedTenantId} pushToast={pushToast} />}

            {/* ==================== TAB 6B: WINDOWS CA & AD AUTO-ENROLLMENT ==================== */}
            {activeTab === "ad_enroll" && (
              <AdEnrollmentView
                tenantId={selectedTenantId}

                isSuperAdmin={me.global_role === "GlobalSuperAdmin"}
                cas={cas}
                onFirewallChange={notifyFirewallChange}
                pushToast={pushToast}
              />
            )}

            {/* ==================== TAB 5: ACCOUNT & MFA ==================== */}
            {activeTab === "account" && <AccountView />}

            {/* ==================== TAB 6: SYSTEM, DB ENCRYPTION & AUDIT ==================== */}
            {activeTab === "users" && (
              <UsersAndRbacView
                isSuperAdmin={Boolean(sys?.is_superadmin)}
                currentUserId={me.id}
                tenants={tenants}
                pushToast={pushToast}
              />
            )}

            {activeTab === "system" && <SystemView />}
          </main>
        </div>
        <HelpAndChangelogModal open={helpOpen} onClose={() => setHelpOpen(false)} />
        <QuickstartModal
          open={quickstartOpen}

          mfaEnabled={me.totp_enabled}
          casCount={cas.length}
          certsCount={certs.length}
          targetsCount={targets.length}
          onNavigate={(tab) => setActiveTab(tab)}
          onClose={(markDone) => {
            if (markDone) localStorage.setItem("autocert_quickstart_done", "1");
            setQuickstartOpen(false);
          }}
        />
      </div>
    </AppContext.Provider>
  );
}
