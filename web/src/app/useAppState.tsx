import { useEffect, useState, useCallback } from "react";
import { useI18n } from "../i18n";
import { setSessionRoles } from "../lib/permissions";
import {
  apiRequest,
  asArray,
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
import { TabKey, ToastMsg } from "./types";

export function useAppState() {
  const { t } = useI18n();
  const [token, setToken] = useState<string>(() => sessionStorage.getItem("autocert_token") || "");
  const [me, setMe] = useState<UserMe | null>(null);
  const [sys, setSys] = useState<SystemInfo | null>(null);
  // Rollen für die Darstellung (Buttons ausblenden) an alle Views weitergeben; durchgesetzt wird im Backend.
  useEffect(() => {
    setSessionRoles(me);
  }, [me]);
  const [activeTab, setActiveTab] = useState<TabKey>("dashboard");
  const [quickstartOpen, setQuickstartOpen] = useState<boolean>(false);
  const [fwHint, setFwHint] = useState<string | null>(() => localStorage.getItem("autocert_fw_ack_reason"));
  const notifyFirewallChange = useCallback((reason: string) => {
    localStorage.setItem("autocert_fw_ack_reason", reason);
    setFwHint(reason);
  }, []);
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
  const loadTenantScopedData = useCallback(
    async (tid: string, tok: string) => {
      if (!tid || !tok) return;
      try {
        const [sum, caList, certList, tgList, auList] = await Promise.all([
          apiRequest<MonitoringSummary>("/api/v1/monitoring/summary", { token: tok, tenantId: tid }),
          apiRequest<CAItem[]>("/api/v1/pki/cas", { token: tok, tenantId: tid }),
          apiRequest<CertItem[]>("/api/v1/certificates", { token: tok, tenantId: tid }),
          apiRequest<TargetItem[]>("/api/v1/targets", { token: tok, tenantId: tid }),
          apiRequest<AuditEntry[]>("/api/v1/audit", { token: tok, tenantId: tid }),
        ]);
        setSummary(sum);
        const safeCAs = asArray(caList);
        setCas(safeCAs);
        const safeCerts = asArray(certList);
        const safeTargets = asArray(tgList);
        setCerts(safeCerts);
        setTargets(safeTargets);
        setAudits(asArray(auList));

        if (
          !localStorage.getItem("autocert_quickstart_done") &&
          safeCAs.length === 0 &&
          safeCerts.length === 0 &&
          safeTargets.length === 0
        ) {
          setQuickstartOpen(true);
        }
      } catch (err) {
        pushToast("err", (err as Error).message);
      }
    },
    [pushToast]
  );
  const bootstrapSession = useCallback(
    async (tok: string) => {
      if (!tok) return;
      try {
        const meResp = await apiRequest<UserMe>("/api/v1/auth/me", { token: tok });
        if (meResp.restriction) {
          // Eingeschränkte Sitzung (Passwortwechsel/MFA-Einrichtung erzwungen): nur das Konto-Menü laden.
          setMe(meResp);
          setActiveTab("account");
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
    [loadTenantScopedData]
  );
  useEffect(() => {
    if (token) {
      bootstrapSession(token);
    }
  }, [token, bootstrapSession]);
  async function handleSelectTenant(newTid: string) {
    setSelectedTenantId(newTid);
    sessionStorage.setItem("autocert_tenant", newTid);
    await loadTenantScopedData(newTid, token);
    pushToast("ok", t("app.tenantContextSwitched"));
  }
  return {
    token,
    setToken,
    me,
    setMe,
    sys,
    setSys,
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
