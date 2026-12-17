import { useEffect, useState, useCallback, useRef } from "react";
import { useI18n } from "../i18n";
import { setSessionRoles } from "../lib/permissions";
import {
  apiRequest,
  asArray,
  isAbortError,
  setOnUnauthorized,
  type Tenant,
  type UserMe,
  type SystemInfo,
  type SystemSettingsItem,
  type CAItem,
  type CertItem,
  type TargetItem,
  type AuditEntry,
  type MonitoringSummary,
} from "../api";
import { TAB_KEYS, type TabKey, type ToastMsg } from "./types";

// Pages that were merged into others: old bookmarks and links lead to the new place.
const MOVED: Record<string, { tab: TabKey; sub: string }> = {
  ad_enroll: { tab: "client_access", sub: "ad" },
  sso: { tab: "users", sub: "sso" },
  firewall: { tab: "system", sub: "network" },
  "targets/scanner": { tab: "monitoring", sub: "probe" },
};

/** Reads `#/<tab>/<subtab…>`; other anchors (e.g. the skip link `#main`) do not change the route (null). */
function parseHash(): { tab: TabKey; sub: string } | null {
  const [prefix, tab, ...rest] = window.location.hash.split("/");
  const sub = rest.join("/");
  if (prefix !== "#") return null;
  const moved = MOVED[tab] ?? MOVED[`${tab}/${sub}`];
  if (moved) return moved;
  return (TAB_KEYS as readonly string[]).includes(tab) ? { tab: tab as TabKey, sub } : { tab: "dashboard", sub: "" };
}

export function useAppState() {
  const { t } = useI18n();
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("autocert_token") || "");
  const [me, setMe] = useState<UserMe | null>(null);
  const [sys, setSys] = useState<SystemInfo | null>(null);
  // Pass roles for display (hiding buttons) to all views; enforcement happens in the backend.
  useEffect(() => {
    setSessionRoles(me);
  }, [me]);
  const [route, setRoute] = useState(() => parseHash() ?? { tab: "dashboard" as TabKey, sub: "" });
  useEffect(() => {
    const onHash = () => {
      const next = parseHash();
      if (next) setRoute(next);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  /** Switches page and subtab via the URL so the back button and links work. */
  const navigate = useCallback((tab: TabKey, sub = "") => {
    window.location.hash = `#/${tab}${sub ? `/${sub}` : ""}`;
    setRoute({ tab, sub });
  }, []);
  const [fwHint, setFwHint] = useState<string | null>(() => localStorage.getItem("autocert_fw_ack_reason"));
  const notifyFirewallChange = useCallback((reason: string) => {
    localStorage.setItem("autocert_fw_ack_reason", reason);
    setFwHint(reason);
  }, []);
  // Open help chapter (file name in docs/); "" = last shown, false = closed. Any page can open the matching chapter.
  const [helpOpen, setHelpOpen] = useState<false | string>(false);
  const [busy, setBusy] = useState<boolean>(false);
  const [toasts, setToasts] = useState<ToastMsg[]>([]);
  const [loginError, setLoginError] = useState("");
  // Domain Data
  const [tenants, setTenants] = useState<Tenant[]>([]);
  const [selectedTenantId, setSelectedTenantId] = useState<string>(
    () => sessionStorage.getItem("autocert_tenant") || ""
  );
  const [summary, setSummary] = useState<MonitoringSummary | null>(null);
  const [cas, setCas] = useState<CAItem[]>([]);
  const [certs, setCerts] = useState<CertItem[]>([]);
  const [targets, setTargets] = useState<TargetItem[]>([]);
  const [audits, setAudits] = useState<AuditEntry[]>([]);
  const [sysSettings, setSysSettings] = useState<SystemSettingsItem | null>(null);
  const pushToast = useCallback((kind: "ok" | "err", text: string) => {
    const id = Date.now() + Math.random();
    setToasts((prev) => [...prev, { id, kind, text }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((x) => x.id !== id));
    }, 5500);
  }, []);
  useEffect(() => {
    setOnUnauthorized(() => {
      sessionStorage.removeItem("autocert_token");
      setToken("");
      setMe(null);
      setLoginError(t("app.sessionHasExpiredPlease"));
    });
  }, [t]);
  const tenantFetchAbortRef = useRef<AbortController | null>(null);
  const fetchTenantScopedData = useCallback(
    async (tid: string, tok: string): Promise<boolean> => {
      if (!tid || !tok) return false;
      tenantFetchAbortRef.current?.abort();
      const ac = new AbortController();
      tenantFetchAbortRef.current = ac;
      try {
        const [sum, caList, certList, tgList, auList] = await Promise.all([
          apiRequest<MonitoringSummary>("/api/v1/monitoring/summary", { token: tok, tenantId: tid, signal: ac.signal }),
          apiRequest<CAItem[]>("/api/v1/pki/cas", { token: tok, tenantId: tid, signal: ac.signal }),
          apiRequest<CertItem[]>("/api/v1/certificates", { token: tok, tenantId: tid, signal: ac.signal }),
          apiRequest<TargetItem[]>("/api/v1/targets", { token: tok, tenantId: tid, signal: ac.signal }),
          apiRequest<AuditEntry[]>("/api/v1/audit", { token: tok, tenantId: tid, signal: ac.signal }),
        ]);
        if (ac.signal.aborted) return false;
        setSummary(sum);
        const safeCAs = asArray(caList);
        setCas(safeCAs);
        const safeCerts = asArray(certList);
        const safeTargets = asArray(tgList);
        setCerts(safeCerts);
        setTargets(safeTargets);
        setAudits(asArray(auList));
        return true;
      } catch (err) {
        if (isAbortError(err)) return false;
        pushToast("err", (err as Error).message);
        return false;
      }
    },
    [pushToast]
  );
  const loadTenantScopedData = useCallback(
    async (tid: string, tok: string): Promise<void> => {
      await fetchTenantScopedData(tid, tok);
    },
    [fetchTenantScopedData]
  );
  const bootstrapSession = useCallback(
    async (tok: string) => {
      if (!tok) return;
      try {
        const meResp = await apiRequest<UserMe>("/api/v1/auth/me", { token: tok });
        if (meResp.restriction) {
          // Restricted session (password change/MFA setup enforced): only load the account menu.
          setMe(meResp);
          navigate("account");
          return;
        }
        const [sysResp, tenantList, settingsResp] = await Promise.all([
          apiRequest<SystemInfo>("/api/v1/system/info", { token: tok }),
          apiRequest<Tenant[]>("/api/v1/tenants", { token: tok }),
          apiRequest<SystemSettingsItem>("/api/v1/system/settings", { token: tok }).catch(() => null),
        ]);
        setMe(meResp);
        setSys(sysResp);
        if (settingsResp) setSysSettings(settingsResp);
        const safeTenants = asArray(tenantList);
        setTenants(safeTenants);

        let tid = sessionStorage.getItem("autocert_tenant") || "";
        if (!tid || !safeTenants.some((x) => x.id === tid)) {
          tid = safeTenants[0]?.id || "";
        }
        setSelectedTenantId(tid);
        if (tid) {
          sessionStorage.setItem("autocert_tenant", tid);
          await loadTenantScopedData(tid, tok);
        }
      } catch (err) {
        sessionStorage.removeItem("autocert_token");
        setToken("");
        setLoginError((err as Error).message);
      }
    },
    [loadTenantScopedData, navigate]
  );
  useEffect(() => {
    if (token) {
      bootstrapSession(token);
    }
  }, [token, bootstrapSession]);
  async function handleSelectTenant(newTid: string) {
    setSelectedTenantId(newTid);
    sessionStorage.setItem("autocert_tenant", newTid);
    const ok = await fetchTenantScopedData(newTid, token);
    if (ok) pushToast("ok", t("app.tenantContextSwitched"));
  }
  return {
    token,
    setToken,
    me,
    setMe,
    sys,
    setSys,
    activeTab: route.tab,
    subTab: route.sub,
    navigate,
    fwHint,
    setFwHint,
    notifyFirewallChange,
    helpOpen,
    setHelpOpen,
    busy,
    setBusy,
    toasts,
    loginError,
    setLoginError,
    tenants,
    setTenants,
    selectedTenantId,
    setSelectedTenantId,
    summary,
    cas,
    certs,
    targets,
    audits,
    sysSettings,
    setSysSettings,
    pushToast,
    loadTenantScopedData,
    bootstrapSession,
    handleSelectTenant,
  };
}

export type AppState = ReturnType<typeof useAppState>;
