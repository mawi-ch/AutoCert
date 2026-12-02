import React, { useState, useEffect } from "react";
import { useI18n } from "../../i18n";
import { Database, Lock, Unlock, Network, Clock } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useConfirm } from "../../components/ConfirmDialog";
import {
  apiRequest,
  asArray,
  type Tenant,
  type SystemInfo,
  type SystemSettingsItem,
  type SchedulerStatusItem,
} from "../../api";
import { useApp } from "../../app/AppContext";

export function SystemView() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const {
    token,
    sys,
    setSys,
    notifyFirewallChange,
    busy,
    setBusy,
    setTenants,
    selectedTenantId,
    audits,
    sysSettings,
    setSysSettings,
    pushToast,
    loadTenantScopedData,
  } = useApp();
  const [initialCRLBaseURL, setInitialCRLBaseURL] = useState("");
  const [schedStatus, setSchedStatus] = useState<SchedulerStatusItem | null>(null);

  // Beim Öffnen den aktuellen Scheduler-Status laden.
  useEffect(() => {
    apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/status")
      .then(setSchedStatus)
      .catch(() => undefined);
  }, []);

  // Referenzwert für den Hinweis "CRL-Basis-URL geändert": der beim Öffnen gespeicherte Wert.
  useEffect(() => {
    if (sysSettings && initialCRLBaseURL === "") setInitialCRLBaseURL(sysSettings.public_crl_base_url || "");
  }, [sysSettings, initialCRLBaseURL]);
  const [sysSubTab, setSysSubTab] = useState<"endpoints" | "security" | "audit">("endpoints");
  // Audit Verification & System Settings
  const [auditResult, setAuditResult] = useState<{ valid: boolean; verified_entries: number } | null>(null);
  const [restartPending, setRestartPending] = useState<boolean>(false);
  async function handleToggleEncryption(nextEnabled: boolean) {
    if (!nextEnabled) {
      const decision = await confirm({
        title: t("system.disableFieldEncryption"),
        message: t("system.privateKeysTenantKeys"),
        confirmLabel: t("system.switchPlaintext"),
        requireText: "KLARTEXT",
      });
      if (!decision.ok) return;
    }
    setBusy(true);
    try {
      const out = await apiRequest<{ db_encryption_enabled: boolean; migrated_secrets: number }>(
        "/api/v1/system/encryption",
        { method: "POST", body: { enabled: nextEnabled } }
      );
      setSys((prev) => (prev ? { ...prev, db_encryption_enabled: out.db_encryption_enabled } : prev));
      const updatedTenants = asArray(await apiRequest<Tenant[]>("/api/v1/tenants"));
      setTenants(updatedTenants);
      pushToast(
        "ok",
        out.db_encryption_enabled
          ? t("system.encryptionEnabledToast", { count: out.migrated_secrets })
          : t("system.encryptionDisabledToast", { count: out.migrated_secrets })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleSaveSystemSettings(e: React.FormEvent) {
    e.preventDefault();
    if (!sysSettings) return;
    setBusy(true);
    try {
      const out = await apiRequest<{ settings: SystemSettingsItem; restart_required: boolean }>(
        "/api/v1/system/settings",
        {
          method: "PUT",
          body: sysSettings,
        }
      );
      setSysSettings(out.settings);
      setInitialCRLBaseURL(out.settings.public_crl_base_url || "");
      setRestartPending(out.restart_required);
      const sysResp = await apiRequest<SystemInfo>("/api/v1/system/info");
      setSys(sysResp);
      notifyFirewallChange(t("system.modulesListenerPorts"));
      pushToast(
        "ok",
        out.restart_required ? t("system.settingsSavedNoteChanged") : t("system.systemSettingsModulesSaved")
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleRunSchedulerNow() {
    setBusy(true);
    try {
      const out = await apiRequest<SchedulerStatusItem>("/api/v1/system/scheduler/run", { method: "POST" });
      setSchedStatus(out);
      pushToast(
        "ok",
        t("system.schedulerRunCompletedProbes", {
          last_probes_count: out.last_probes_count,
          last_renewed_count: out.last_renewed_count,
          last_crls_count: out.last_crls_count,
        })
      );
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleVerifyAudit() {
    setBusy(true);
    try {
      const out = await apiRequest<{ valid: boolean; verified_entries: number }>("/api/v1/audit/verify");
      setAuditResult(out);
      pushToast("ok", t("system.sha256HashChain", { verified_entries: out.verified_entries }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-bold">{t("system.systemEndpointsAudit")}</h2>
          <p className="text-xs text-slate-600 dark:text-slate-400">{t("system.centralManagement5Listener")}</p>
        </div>
        <SubTabBar
          activeId={sysSubTab}
          onChange={setSysSubTab}
          tabs={[
            {
              id: "endpoints",
              label: `1. ${t("system.endpointsParameters")}`,
              icon: <Network className="w-3.5 h-3.5" />,
            },
            {
              id: "security",
              label: `2. ${t("system.securityScheduler")}`,
              icon: <Lock className="w-3.5 h-3.5" />,
            },
            {
              id: "audit",
              label: `3. ${t("system.auditLog")}`,
              count: audits.length,
              icon: <Database className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>

      {/* SUB-TAB 2: SICHERHEIT & SCHEDULER */}
      {sysSubTab === "security" && schedStatus && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h3 className="text-base font-bold flex items-center gap-2">
              <Clock className="w-4 h-4 text-sky-500" />
              {t("system.automatedBackgroundScheduler")}
              <span className="px-2 py-0.5 rounded-full text-[11px] bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                {t("system.everyMin", { interval_minutes: schedStatus.interval_minutes })}
              </span>
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">{t("system.automaticallyRunsLiveTls")}</p>
            <div className="text-xs font-mono text-slate-600 dark:text-slate-300 pt-1">
              {t("system.runs")} {schedStatus.run_count} {t("system.probes")} {schedStatus.last_probes_count}{" "}
              {t("system.renewals")} {schedStatus.last_renewed_count} · CRLs: {schedStatus.last_crls_count}
              {schedStatus.last_run_at
                ? ` · ${t("system.lastRun")} ${schedStatus.last_run_at.slice(0, 19).replace("T", " ")} UTC`
                : ""}
            </div>
          </div>
          <button
            type="button"
            onClick={handleRunSchedulerNow}
            disabled={busy || !sys?.is_superadmin}
            className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
          >
            {t("system.runSchedulerNow")}
          </button>
        </div>
      )}

      {/* SUB-TAB 1: ZUGANGSPUNKTE, IP-ACLs & PARAMETER */}
      {sysSubTab === "endpoints" && sysSettings && (
        <form
          onSubmit={handleSaveSystemSettings}
          className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-lg font-bold">{t("system.modularPkiFeaturesEndpoints")}</h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">{t("system.togglePkiModulesGlobally")}</p>
            </div>
            {restartPending && (
              <span className="px-3 py-1 rounded-full text-xs font-semibold bg-amber-100 text-amber-900 dark:bg-amber-500/20 dark:text-amber-200 border border-amber-400/50">
                {t("system.portChangeServerRestart")}
              </span>
            )}
          </div>

          {/* Kombinierte Module, Zugangspunkte & IP-ACLs */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                  {t("system.modulesEndpointsIpAccess")}
                </div>
                <div className="text-[11px] text-slate-500">{t("system.toggleModulesCentrallyReflected")}</div>
              </div>
              <button
                type="button"
                onClick={() => {
                  const def = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128";
                  setSysSettings({
                    ...sysSettings,
                    admin_ip_allowlist_csv: def,
                    acme_ip_allowlist_csv: def,
                    win_ca_ip_allowlist_csv: def,
                    agent_ip_allowlist_csv: def,
                    crl_ip_allowlist_csv: def,
                  });
                }}
                className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 hover:bg-slate-300 dark:hover:bg-slate-700 text-[11px] font-semibold cursor-pointer"
              >
                {t("system.resetRfc1918Loopback")}
              </button>
            </div>
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {/* 1. Admin Web-UI */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.adminWebUi")}
                  </div>
                  <div className="text-[11px] text-slate-500">{t("system.adminUiRestApi")}</div>
                </div>
                <div className="lg:col-span-2">
                  <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    {t("system.coreActive")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.admin_listen_addr}
                    onChange={(e) => setSysSettings({ ...sysSettings, admin_listen_addr: e.target.value })}
                    placeholder=":8443"
                    aria-label={t("system.adminWebUiPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.admin_ip_allowlist_csv || ""}
                    onChange={(e) => setSysSettings({ ...sysSettings, admin_ip_allowlist_csv: e.target.value })}
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.adminWebUiIp")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>

              {/* 2. ACME Enrollment (Public & Intern) */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.acmeEnrollment")}
                  </div>
                  <div className="text-[11px] text-slate-500">{t("system.internalPublicProxyExchange")}</div>
                </div>
                <div className="lg:col-span-2 flex flex-col gap-1 text-[11px]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.public_acme_enabled}
                      onChange={(e) => setSysSettings({ ...sysSettings, public_acme_enabled: e.target.checked })}
                    />
                    <span>{t("system.publicAcme")}</span>
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.internal_pki_enabled}
                      onChange={(e) => setSysSettings({ ...sysSettings, internal_pki_enabled: e.target.checked })}
                    />
                    <span>{t("system.internalPki")}</span>
                  </label>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.enroll_listen_addr}
                    onChange={(e) => setSysSettings({ ...sysSettings, enroll_listen_addr: e.target.value })}
                    placeholder=":8444"
                    aria-label={t("system.acmeEnrollmentPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.acme_ip_allowlist_csv || ""}
                    onChange={(e) => setSysSettings({ ...sysSettings, acme_ip_allowlist_csv: e.target.value })}
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.acmeEnrollmentIpAcl")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>

              {/* 3. Windows CA (XCEP/WSTEP) */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.windowsCaXcepWstep")}
                  </div>
                  <div className="text-[11px] text-slate-500">{t("system.adAutoEnrollmentGpo")}</div>
                </div>
                <div className="lg:col-span-2 text-[11px]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.win_ca_enabled}
                      onChange={(e) => setSysSettings({ ...sysSettings, win_ca_enabled: e.target.checked })}
                    />
                    <span>{sysSettings.win_ca_enabled ? t("common.enabled") : t("system.disabled")}</span>
                  </label>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.win_ca_listen_addr}
                    onChange={(e) => setSysSettings({ ...sysSettings, win_ca_listen_addr: e.target.value })}
                    placeholder=":8445"
                    aria-label={t("system.windowsCaPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.win_ca_ip_allowlist_csv || ""}
                    onChange={(e) => setSysSettings({ ...sysSettings, win_ca_ip_allowlist_csv: e.target.value })}
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.windowsCaIpAcl")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>

              {/* 4. Agent & Site-Relay */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.agentSiteRelay")}
                  </div>
                  <div className="text-[11px] text-slate-500">{t("system.outboundMtlsPolling")}</div>
                </div>
                <div className="lg:col-span-2">
                  <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    {t("system.coreActive")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.agent_listen_addr || ":8446"}
                    onChange={(e) => setSysSettings({ ...sysSettings, agent_listen_addr: e.target.value })}
                    placeholder=":8446"
                    aria-label={t("system.agentSiteRelayPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.agent_ip_allowlist_csv || ""}
                    onChange={(e) => setSysSettings({ ...sysSettings, agent_ip_allowlist_csv: e.target.value })}
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.agentSiteRelayIp")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>

              {/* 5. CRL / OCSP HTTP */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.crlOcspHttp")}
                  </div>
                  <div className="text-[11px] text-slate-500">{t("system.publicRevocationOcsp")}</div>
                </div>
                <div className="lg:col-span-2">
                  <span
                    className={`inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold ${sysSettings.internal_pki_enabled ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500"}`}
                  >
                    {sysSettings.internal_pki_enabled ? t("system.viaInternalPki") : t("system.offPkiOff")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.crl_listen_addr}
                    onChange={(e) => setSysSettings({ ...sysSettings, crl_listen_addr: e.target.value })}
                    placeholder=":8080"
                    aria-label={t("system.crlOcspHttpPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.crl_ip_allowlist_csv || ""}
                    onChange={(e) => setSysSettings({ ...sysSettings, crl_ip_allowlist_csv: e.target.value })}
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.crlOcspHttpIp")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>
            </div>
          </div>

          {/* Betriebsparameter */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium mb-1">{t("system.baseDomainFqdn")}</label>
              <input
                value={sysSettings.base_domain}
                onChange={(e) => setSysSettings({ ...sysSettings, base_domain: e.target.value })}
                placeholder="pki.example.com"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div className="sm:col-span-2">
              <label className="block text-xs font-medium mb-1">{t("system.publicCrlOcspBase")}</label>
              <input
                value={sysSettings.public_crl_base_url}
                onChange={(e) => setSysSettings({ ...sysSettings, public_crl_base_url: e.target.value })}
                placeholder="http://pki.example.com:8080, http://crl2.example.com:8080"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
              {sysSettings.public_crl_base_url !== initialCRLBaseURL && (
                <div className="mt-2 p-2.5 rounded-xl bg-amber-500/15 border border-amber-500/40 text-xs text-amber-800 dark:text-amber-200">
                  {t("system.warningAlreadyIssuedCertificates")}
                </div>
              )}
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("system.rateLimitReqS")}</label>
              <input
                type="number"
                min={1}
                value={sysSettings.rate_limit_rps}
                onChange={(e) => setSysSettings({ ...sysSettings, rate_limit_rps: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("system.maxFailedLogins")}</label>
              <input
                type="number"
                min={3}
                value={sysSettings.bruteforce_max_attempts}
                onChange={(e) => setSysSettings({ ...sysSettings, bruteforce_max_attempts: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("system.lockoutDurationMin")}</label>
              <input
                type="number"
                min={1}
                value={sysSettings.bruteforce_lockout_minutes}
                onChange={(e) => setSysSettings({ ...sysSettings, bruteforce_lockout_minutes: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">{t("system.backupRetentionDays")}</label>
              <input
                type="number"
                min={1}
                value={sysSettings.backup_retention_days}
                onChange={(e) => setSysSettings({ ...sysSettings, backup_retention_days: Number(e.target.value) })}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={busy || !sys?.is_superadmin}
              className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("system.saveModulesParameters")}
            </button>
          </div>
        </form>
      )}

      {sysSubTab === "security" && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-6">
          <div className="max-w-2xl space-y-1.5">
            <div className="flex items-center gap-2.5">
              {sys?.db_encryption_enabled ? (
                <Lock className="w-5 h-5 text-sky-400" />
              ) : (
                <Unlock className="w-5 h-5 text-amber-400" />
              )}
              <h3 className="text-lg font-bold">
                {t("system.postgresqlFieldEncryption")}{" "}
                {sys?.db_encryption_enabled ? t("system.aes256GcmEnvelope") : t("system.offPlaintextDb")}
              </h3>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">{t("system.controlsWhetherPrivateKeys")}</p>
          </div>

          <div className="flex gap-3">
            <button
              onClick={() => handleToggleEncryption(true)}
              disabled={busy || sys?.db_encryption_enabled === true}
              className="px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("system.enableEncryptionAes256")}
            </button>
            <button
              onClick={() => handleToggleEncryption(false)}
              disabled={busy || sys?.db_encryption_enabled === false}
              className="px-4 py-2.5 rounded-xl bg-amber-600 hover:bg-amber-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
            >
              {t("system.disableEncryptionPlaintext")}
            </button>
          </div>
        </div>
      )}

      {sysSubTab === "audit" && (
        <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h3 className="text-lg font-bold">{t("system.tamperEvidentSha256")}</h3>
              {auditResult && (
                <p className="text-xs text-emerald-400 mt-1">
                  ✅ {t("system.cryptographicVerificationSucceeded")} {auditResult.verified_entries}{" "}
                  {t("system.chainedEntriesVerified")}
                </p>
              )}
            </div>
            <button
              onClick={handleVerifyAudit}
              disabled={busy}
              className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("system.verifyHashChain")}
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-slate-400 border-b border-slate-800">
                  <th className="py-2">Seq</th>
                  <th className="py-2">{t("system.timestampUtc")}</th>
                  <th className="py-2">{t("system.actor")}</th>
                  <th className="py-2">{t("common.action")}</th>
                  <th className="py-2">{t("system.resource")}</th>
                  <th className="py-2">SHA-256 Entry-Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {audits.map((a) => (
                  <tr key={a.seq}>
                    <td className="py-2.5 font-mono text-sky-400">#{a.seq}</td>
                    <td className="py-2.5">{(a.occurred_at || "").slice(0, 19).replace("T", " ")}</td>
                    <td className="py-2.5 font-medium">{a.actor}</td>
                    <td className="py-2.5 font-mono">{a.action}</td>
                    <td className="py-2.5">
                      {a.resource_type}:{a.resource_id.slice(0, 10)}
                    </td>
                    <td className="py-2.5 font-mono text-slate-500">{a.entry_hash.slice(0, 20)}…</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
