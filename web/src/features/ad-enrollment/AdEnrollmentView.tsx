import React, { useEffect, useState } from "react";
import { CopyButton } from "../../components/CopyButton";
import { Download, Laptop, Power, ShieldCheck } from "lucide-react";
import { CAItem, apiRequest, downloadAuthorizedFile } from "../../api";
import { useI18n } from "../../i18n";
import { secretInputProps } from "../../lib/noAutofill";
import { useConfirm } from "../../components/ConfirmDialog";

interface Props {
  tenantId: string;
  isSuperAdmin: boolean;
  cas: CAItem[];
  onFirewallChange?: (reason: string) => void;
  pushToast: (kind: "ok" | "err", msg: string) => void;
}

interface ADConfigState {
  win_ca_enabled: boolean;
  win_ca_listen_addr: string;
  cep_url: string;
  ces_url: string;
  gpo_enroll_url: string;
  issuing_ca_id: string;
  allow_computer_template: boolean;
  allow_user_template: boolean;
  allow_dc_template: boolean;
  embed_sid_extension: boolean;
  validity_days: number;
  provisioner_user: string;
  has_provisioner_pass: boolean;
}

export function AdEnrollmentView({ tenantId, isSuperAdmin, cas, onFirewallChange, pushToast }: Props) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const [cfg, setCfg] = useState<ADConfigState | null>(null);
  const [provPass, setProvPass] = useState("");
  const [busy, setBusy] = useState(false);

  const issuingCAs = cas.filter((c) => c.ca_type !== "root" && c.status === "active");

  async function loadConfig() {
    try {
      const res = await apiRequest<ADConfigState>("/api/v1/ad/enrollment/config");
      setCfg(res);
    } catch (err) {
      pushToast("err", (err as Error).message);
    }
  }

  useEffect(() => {
    void loadConfig();
  }, [tenantId]);

  async function handleToggleModule(nextEnabled: boolean) {
    if (
      !nextEnabled &&
      !(
        await confirm({
          title: t("adEnrollment.disableConfirmTitle"),
          message: t("adEnrollment.disableConfirmText"),
          confirmLabel: t("adEnrollment.disableModule"),
        })
      ).ok
    )
      return;
    setBusy(true);
    try {
      const out = await apiRequest<{ win_ca_enabled: boolean }>("/api/v1/system/modules", {
        method: "POST",
        body: { win_ca_enabled: nextEnabled },
      });
      setCfg((prev) => (prev ? { ...prev, win_ca_enabled: out.win_ca_enabled } : prev));
      pushToast(
        "ok",
        out.win_ca_enabled ? t("adEnrollment.moduleEnabledToast") : t("adEnrollment.moduleDisabledToast"),
      );
      onFirewallChange?.(
        t("adEnrollment.firewallHintWinCa", {
          state: out.win_ca_enabled ? t("common.on") : t("common.off"),
        }),
      );
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveConfig(e: React.FormEvent) {
    e.preventDefault();
    if (!cfg) return;
    setBusy(true);
    try {
      await apiRequest("/api/v1/ad/enrollment/config", {
        method: "PUT",
        body: {
          issuing_ca_id: cfg.issuing_ca_id,
          allow_computer_template: cfg.allow_computer_template,
          allow_user_template: cfg.allow_user_template,
          allow_dc_template: cfg.allow_dc_template,
          embed_sid_extension: cfg.embed_sid_extension,
          validity_days: Number(cfg.validity_days) || 365,
          provisioner_user: cfg.provisioner_user,
          provisioner_password: provPass,
        },
      });
      setProvPass("");
      pushToast("ok", t("adEnrollment.adAutoEnrollmentConfiguration"));
      await loadConfig();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Globaler Modul-Schalter */}
      <div className="p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
        <div className="max-w-2xl space-y-1">
          <div className="flex items-center gap-2.5">
            <Laptop className="w-5 h-5 text-sky-500" />
            <h3 className="text-base font-bold">
              {t("adEnrollment.modularWindowsCaAd")} (Port {cfg?.win_ca_listen_addr || ":8445"})
            </h3>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                cfg?.win_ca_enabled
                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                  : "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
              }`}
            >
              {cfg?.win_ca_enabled ? t("common.active") : t("adEnrollment.disabled")}
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {t("adEnrollment.isolatedDedicated4thHttps", {
              v1: cfg?.win_ca_listen_addr || ":8445",
            })}
          </p>
        </div>

        {isSuperAdmin && cfg && (
          <div className="flex gap-2">
            <button
              onClick={() => handleToggleModule(true)}
              disabled={busy || cfg.win_ca_enabled}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" /> {t("adEnrollment.enableModule")}
            </button>
            <button
              onClick={() => handleToggleModule(false)}
              disabled={busy || !cfg.win_ca_enabled}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" /> {t("adEnrollment.disableModule")}
            </button>
          </div>
        )}
      </div>

      {/* Grafische Architektur: offen nur, solange das Modul aus ist */}
      <details
        open={!cfg?.win_ca_enabled}
        className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3"
      >
        <summary className="flex flex-wrap items-center justify-between gap-2 cursor-pointer">
          <h3 className="text-sm font-bold inline-flex items-center gap-2">
            <Laptop className="w-4 h-4 text-sky-500" />
            {t("adEnrollment.flowWindowsAdAuto")}
          </h3>
          <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/15 text-sky-700 dark:text-sky-300">
            MS-XCEP / MS-WSTEP ({cfg?.win_ca_listen_addr || ":8445"})
          </span>
        </summary>
        <div className="overflow-x-auto">
          <svg viewBox="0 0 920 135" className="w-full min-w-[660px] h-auto select-none">
            <defs>
              <marker id="adArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
              </marker>
            </defs>
            <rect
              x="12"
              y="18"
              width="250"
              height="98"
              rx="12"
              className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700"
              strokeWidth="1.5"
            />
            <text x="28" y="42" className="fill-slate-800 dark:fill-slate-100 text-[12px] font-bold">
              {t("adEnrollment.n1ActiveDirectoryGpo")}
            </text>
            <text x="28" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • NTAuthCertificates + Root CA
            </text>
            <text x="28" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("adEnrollment.gpoPushesCepCes")}
            </text>
            <text x="28" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              Deploy-AutoCertGPO.ps1
            </text>

            <rect
              x="335"
              y="18"
              width="250"
              height="98"
              rx="12"
              className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70"
              strokeWidth="1.5"
            />
            <text x="351" y="42" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">
              {t("adEnrollment.n2WindowsClientsUsers")}
            </text>
            <text x="351" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("adEnrollment.pollPoliciesViaMs")}
            </text>
            <text x="351" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("adEnrollment.submitCsrViaMs")}
            </text>
            <text x="351" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              802.1X · LDAPS · S/MIME · EFS
            </text>

            <rect
              x="658"
              y="18"
              width="248"
              height="98"
              rx="12"
              className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500"
              strokeWidth="1.6"
            />
            <text x="674" y="42" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">
              {t("adEnrollment.n3AutocertWinCa")} ({cfg?.win_ca_listen_addr || ":8445"})
            </text>
            <text x="674" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("adEnrollment.signsIssuingSubCa")}
            </text>
            <text x="674" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">
              • {t("adEnrollment.embedsStrongSidKb5014754")}
            </text>
            <text x="674" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">
              • {t("adEnrollment.servesCrlOcsp8080")}
            </text>

            <line x1="262" y1="67" x2="331" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#adArr)" />
            <line x1="585" y1="67" x2="654" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#adArr)" />
          </svg>
        </div>
      </details>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Konfiguration */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-500" /> {t("adEnrollment.adTemplatesProvisionerAccess")}
          </h3>
          {cfg && (
            <form onSubmit={handleSaveConfig} className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">{t("adEnrollment.issuingSubCa")}</label>
                <select
                  value={cfg.issuing_ca_id}
                  onChange={(e) => setCfg({ ...cfg, issuing_ca_id: e.target.value })}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{t("common.selectActiveIssuingSub")}</option>
                  {issuingCAs.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.common_name} ({c.slug})
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-2 p-3.5 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs">
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_computer_template}
                    onChange={(e) =>
                      setCfg({
                        ...cfg,
                        allow_computer_template: e.target.checked,
                      })
                    }
                  />
                  {t("adEnrollment.templateAutocertComputerServerauth")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_user_template}
                    onChange={(e) => setCfg({ ...cfg, allow_user_template: e.target.checked })}
                  />
                  {t("adEnrollment.templateAutocertUserClientauth")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_dc_template}
                    onChange={(e) => setCfg({ ...cfg, allow_dc_template: e.target.checked })}
                  />
                  {t("adEnrollment.templateAutocertDomaincontrollerLdaps")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-semibold text-sky-700 dark:text-sky-300 pt-1">
                  <input
                    type="checkbox"
                    checked={cfg.embed_sid_extension}
                    onChange={(e) => setCfg({ ...cfg, embed_sid_extension: e.target.checked })}
                  />
                  {t("adEnrollment.embedMicrosoftStrongCertificate")}
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium mb-1">{t("adEnrollment.validityDays")}</label>
                  <input
                    type="number"
                    value={cfg.validity_days}
                    onChange={(e) => setCfg({ ...cfg, validity_days: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">{t("adEnrollment.provisionerUsername")}</label>
                  <input
                    value={cfg.provisioner_user}
                    onChange={(e) => setCfg({ ...cfg, provisioner_user: e.target.value })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  {t("adEnrollment.provisionerPassword")}{" "}
                  {cfg.has_provisioner_pass ? t("adEnrollment.setLeaveBlankKeep") : "*"}
                </label>
                <input
                  type="password"
                  {...secretInputProps}
                  value={provPass}
                  onChange={(e) => setProvPass(e.target.value)}
                  placeholder={t("adEnrollment.setStrongGpoCep")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>

              <button
                type="submit"
                disabled={busy || !isSuperAdmin}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                {t("adEnrollment.saveAdAutoEnrollment")}
              </button>
            </form>
          )}
        </div>

        {/* GPO Export & CEP/CES URLs */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold">{t("adEnrollment.gpoDeploymentWindowsCep")}</h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {t("adEnrollment.powershellPackageAutomaticallyPublishes")}
          </p>

          {cfg && (
            <div className="space-y-2.5 text-xs">
              {[
                ["MS-XCEP Policy URL (CEP)", cfg.cep_url],
                ["MS-WSTEP Enrollment URL (CES)", cfg.ces_url],
                ["GPO JSON Enrollment URL", cfg.gpo_enroll_url],
              ].map(([lbl, val]) => (
                <div
                  key={lbl}
                  className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800"
                >
                  <div className="text-[11px] font-semibold text-slate-500 mb-1">{lbl}</div>
                  <div className="flex items-center justify-between gap-2">
                    <code className="font-mono text-sky-700 dark:text-sky-300 break-all">{val}</code>
                    <CopyButton text={val} />
                  </div>
                </div>
              ))}
            </div>
          )}

          <button
            onClick={() =>
              downloadAuthorizedFile("/api/v1/ad/enrollment/gpo-script", "Deploy-AutoCertGPO.ps1").catch((err) =>
                pushToast("err", (err as Error).message),
              )
            }
            disabled={!cfg?.issuing_ca_id}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
          >
            <Download className="w-4 h-4" /> {t("adEnrollment.downloadDeployAutocertgpoPs1")}
          </button>
        </div>
      </div>
    </div>
  );
}
