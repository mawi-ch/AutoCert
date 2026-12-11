import React, { useEffect, useState } from "react";
import { useI18n } from "../../../i18n";
import {
  apiRequest,
  type SystemInfo,
  type SystemSettingsItem,
} from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useSystemCtx } from "../SystemContext";
import { RestartHint } from "../../../components/RestartHint";
import { Callout } from "../../../components/Callout";
import { useConfirm } from "../../../components/ConfirmDialog";
import { DnsZoneServers } from "../DnsZoneServers";

export function SystemAccessTab() {
  const { t } = useI18n();
  const {
    sys,
    setSys,
    notifyFirewallChange,
    busy,
    setBusy,
    sysSettings,
    setSysSettings,
    pushToast,
  } = useApp();
  const { initialCRLBaseURL, setInitialCRLBaseURL } = useSystemCtx();
  const confirm = useConfirm();
  // Last saved state: basis for the confirmation on consequential changes.
  const [saved, setSaved] = useState<SystemSettingsItem | null>(sysSettings);
  useEffect(() => {
    if (!saved && sysSettings) setSaved(sysSettings);
  }, [saved, sysSettings]);
  async function handleSaveSystemSettings(e: React.FormEvent) {
    e.preventDefault();
    if (!sysSettings) return;
    const risks: string[] = [];
    if (saved) {
      if (sysSettings.public_crl_base_url !== saved.public_crl_base_url)
        risks.push(t("system.riskCrlBase"));
      if (
        sysSettings.admin_listen_addr !== saved.admin_listen_addr ||
        (sysSettings.admin_ip_allowlist_csv || "") !==
          (saved.admin_ip_allowlist_csv || "")
      )
        risks.push(t("system.riskAdminAccess"));
      const off = (
        [
          ["public_acme_enabled", t("system.modulePublicAcme")],
          ["internal_pki_enabled", t("system.moduleInternalPki")],
          ["win_ca_enabled", t("system.moduleWinCa")],
        ] as const
      )
        .filter(([k]) => saved[k] && !sysSettings[k])
        .map(([, label]) => label);
      if (off.length)
        risks.push(t("system.riskModuleOff", { modules: off.join(", ") }));
    }
    if (
      risks.length &&
      !(
        await confirm({
          title: t("system.riskConfirmTitle"),
          message: (
            <ul className="list-disc pl-5 space-y-1.5">
              {risks.map((r) => (
                <li key={r}>{r}</li>
              ))}
            </ul>
          ),
          confirmLabel: t("system.riskConfirmSave"),
        })
      ).ok
    )
      return;
    setBusy(true);
    try {
      const out = await apiRequest<{
        settings: SystemSettingsItem;
        restart_required: boolean;
      }>("/api/v1/system/settings", {
        method: "PUT",
        body: sysSettings,
      });
      setSysSettings(out.settings);
      setSaved(out.settings);
      setInitialCRLBaseURL(out.settings.public_crl_base_url || "");
      const sysResp = await apiRequest<SystemInfo>("/api/v1/system/info");
      setSys(sysResp);
      notifyFirewallChange(t("system.modulesListenerPorts"));
      pushToast(
        "ok",
        out.restart_required
          ? t("system.settingsSavedNoteChanged")
          : t("system.systemSettingsModulesSaved"),
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      {sysSettings && (
        <form
          onSubmit={handleSaveSystemSettings}
          className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-lg font-bold">
                {t("system.modularPkiFeaturesEndpoints")}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("system.togglePkiModulesGlobally")}
              </p>
            </div>
          </div>
          <RestartHint />
          <h4 className="text-sm font-bold text-slate-800 dark:text-slate-100">
            {t("system.secAddress")}
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.baseDomainFqdn")}
              </label>
              <input
                value={sysSettings.base_domain}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    base_domain: e.target.value,
                  })
                }
                placeholder="pki.example.com"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.publicCrlOcspBase")}
              </label>
              <input
                value={sysSettings.public_crl_base_url}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    public_crl_base_url: e.target.value,
                  })
                }
                placeholder="http://pki.example.com:8080, http://crl2.example.com:8080"
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
              {sysSettings.public_crl_base_url !== initialCRLBaseURL && (
                <div className="mt-2">
                  <Callout tone="danger" title={t("system.crlChangeTitle")}>
                    {t("system.warningAlreadyIssuedCertificates")}
                  </Callout>
                </div>
              )}
            </div>
          </div>
          <h4 className="text-sm font-bold text-slate-800 dark:text-slate-100 pt-2 border-t border-slate-200 dark:border-slate-800">
            {t("system.secFeatures")}
          </h4>

          {/* Combined modules, access points & IP ACLs */}
          <div className="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="text-xs font-bold text-slate-800 dark:text-slate-200">
                  {t("system.modulesEndpointsIpAccess")}
                </div>
                <div className="text-[11px] text-slate-500">
                  {t("system.toggleModulesCentrallyReflected")}
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  const def =
                    "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128";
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
                  <div className="text-[11px] text-slate-500">
                    {t("system.adminUiRestApi")}
                  </div>
                </div>
                <div className="lg:col-span-2">
                  <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    {t("system.coreActive")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.admin_listen_addr}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        admin_listen_addr: e.target.value,
                      })
                    }
                    placeholder=":8443"
                    aria-label={t("system.adminWebUiPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.admin_ip_allowlist_csv || ""}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        admin_ip_allowlist_csv: e.target.value,
                      })
                    }
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.adminWebUiIp")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>

              {/* 2. ACME enrollment (public & internal) */}
              <div className="px-4 py-2.5 grid grid-cols-1 lg:grid-cols-12 gap-2.5 items-center">
                <div className="lg:col-span-3">
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    {t("system.acmeEnrollment")}
                  </div>
                  <div className="text-[11px] text-slate-500">
                    {t("system.internalPublicProxyExchange")}
                  </div>
                </div>
                <div className="lg:col-span-2 flex flex-col gap-1 text-[11px]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.public_acme_enabled}
                      onChange={(e) =>
                        setSysSettings({
                          ...sysSettings,
                          public_acme_enabled: e.target.checked,
                        })
                      }
                    />
                    <span>{t("system.publicAcme")}</span>
                  </label>
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.internal_pki_enabled}
                      onChange={(e) =>
                        setSysSettings({
                          ...sysSettings,
                          internal_pki_enabled: e.target.checked,
                        })
                      }
                    />
                    <span>{t("system.internalPki")}</span>
                  </label>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.enroll_listen_addr}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        enroll_listen_addr: e.target.value,
                      })
                    }
                    placeholder=":8444"
                    aria-label={t("system.acmeEnrollmentPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.acme_ip_allowlist_csv || ""}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        acme_ip_allowlist_csv: e.target.value,
                      })
                    }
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
                  <div className="text-[11px] text-slate-500">
                    {t("system.adAutoEnrollmentGpo")}
                  </div>
                </div>
                <div className="lg:col-span-2 text-[11px]">
                  <label className="inline-flex items-center gap-1.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={sysSettings.win_ca_enabled}
                      onChange={(e) =>
                        setSysSettings({
                          ...sysSettings,
                          win_ca_enabled: e.target.checked,
                        })
                      }
                    />
                    <span>
                      {sysSettings.win_ca_enabled
                        ? t("common.enabled")
                        : t("system.disabled")}
                    </span>
                  </label>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.win_ca_listen_addr}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        win_ca_listen_addr: e.target.value,
                      })
                    }
                    placeholder=":8445"
                    aria-label={t("system.windowsCaPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.win_ca_ip_allowlist_csv || ""}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        win_ca_ip_allowlist_csv: e.target.value,
                      })
                    }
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
                  <div className="text-[11px] text-slate-500">
                    {t("system.outboundMtlsPolling")}
                  </div>
                </div>
                <div className="lg:col-span-2">
                  <span className="inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    {t("system.coreActive")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.agent_listen_addr || ":8446"}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        agent_listen_addr: e.target.value,
                      })
                    }
                    placeholder=":8446"
                    aria-label={t("system.agentSiteRelayPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.agent_ip_allowlist_csv || ""}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        agent_ip_allowlist_csv: e.target.value,
                      })
                    }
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
                  <div className="text-[11px] text-slate-500">
                    {t("system.publicRevocationOcsp")}
                  </div>
                </div>
                <div className="lg:col-span-2">
                  <span
                    className={`inline-flex px-2 py-0.5 rounded-full text-[10px] font-semibold ${sysSettings.internal_pki_enabled ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" : "bg-slate-200 dark:bg-slate-800 text-slate-500"}`}
                  >
                    {sysSettings.internal_pki_enabled
                      ? t("system.viaInternalPki")
                      : t("system.offPkiOff")}
                  </span>
                </div>
                <div className="lg:col-span-2">
                  <input
                    value={sysSettings.crl_listen_addr}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        crl_listen_addr: e.target.value,
                      })
                    }
                    placeholder=":8080"
                    aria-label={t("system.crlOcspHttpPort")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
                <div className="lg:col-span-5">
                  <input
                    value={sysSettings.crl_ip_allowlist_csv || ""}
                    onChange={(e) =>
                      setSysSettings({
                        ...sysSettings,
                        crl_ip_allowlist_csv: e.target.value,
                      })
                    }
                    placeholder="10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,::1/128"
                    aria-label={t("system.crlOcspHttpIp")}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs font-mono"
                  />
                </div>
              </div>
            </div>
          </div>

          <h4 className="text-sm font-bold text-slate-800 dark:text-slate-100 pt-2 border-t border-slate-200 dark:border-slate-800">
            {t("system.secSecurity")}
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.rateLimitReqS")}
              </label>
              <input
                type="number"
                min={1}
                value={sysSettings.rate_limit_rps}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    rate_limit_rps: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.maxFailedLogins")}
              </label>
              <input
                type="number"
                min={3}
                value={sysSettings.bruteforce_max_attempts}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    bruteforce_max_attempts: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.lockoutDurationMin")}
              </label>
              <input
                type="number"
                min={1}
                value={sysSettings.bruteforce_lockout_minutes}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    bruteforce_lockout_minutes: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
          </div>
          <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer pt-1">
            <input
              type="checkbox"
              checked={sysSettings.hsts_include_subdomains ?? true}
              onChange={(e) =>
                setSysSettings({
                  ...sysSettings,
                  hsts_include_subdomains: e.target.checked,
                })
              }
              className="mt-0.5 rounded"
            />
            <span>
              <span className="font-medium block">{t("system.hstsIncludeSubdomains")}</span>
              <span className="text-[11px] text-slate-500">{t("system.hstsIncludeSubdomainsHelp")}</span>
            </span>
          </label>
          <h4 className="text-sm font-bold text-slate-800 dark:text-slate-100 pt-2 border-t border-slate-200 dark:border-slate-800">
            {t("system.secOperations")}
          </h4>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label className="block text-xs font-medium mb-1">
                {t("system.backupRetentionDays")}
              </label>
              <input
                type="number"
                min={1}
                value={sysSettings.backup_retention_days}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    backup_retention_days: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
            </div>
            <label className="block text-xs font-medium">
              <span className="block mb-1">
                {t("system.revokeReplacedAfterDays")}
              </span>
              <input
                type="number"
                min={0}
                max={365}
                value={sysSettings.revoke_replaced_after_days ?? 0}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    revoke_replaced_after_days: Number(e.target.value),
                  })
                }
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <span className="block mt-1 font-normal text-slate-500">
                {t("system.revokeReplacedHelp")}
              </span>
            </label>
            <label className="block text-xs font-medium">
              <span className="block mb-1">{t("system.acmeDnsResolver")}</span>
              <input
                value={sysSettings.acme_dns_resolver ?? ""}
                onChange={(e) =>
                  setSysSettings({
                    ...sysSettings,
                    acme_dns_resolver: e.target.value,
                  })
                }
                placeholder={t("system.acmeDnsResolverPlaceholder")}
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
              />
              <span className="block mt-1 font-normal text-slate-500">
                {t("system.acmeDnsResolverHelp")}
              </span>
            </label>
          </div>

          <DnsZoneServers
            value={sysSettings.dns_zone_servers ?? []}
            onChange={(v) =>
              setSysSettings({ ...sysSettings, dns_zone_servers: v })
            }
          />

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
    </>
  );
}
