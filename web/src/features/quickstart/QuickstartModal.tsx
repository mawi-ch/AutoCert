import React, { useState } from "react";
import { ArrowRight, CheckCircle2, Compass, Globe, Award, Laptop, ServerCog, ShieldCheck, X } from "lucide-react";
import { useI18n } from "../../i18n";

export type QuickstartGoal = "public_ssl" | "internal_pki" | "win_ad" | "rollout_monitor";

interface Props {
  open: boolean;
  mfaEnabled: boolean;
  casCount: number;
  certsCount: number;
  targetsCount: number;
  onNavigate: (tab: "public_acme" | "pki" | "ad_enroll" | "targets" | "monitoring" | "firewall" | "account" | "system") => void;
  onClose: (markDone: boolean) => void;
}

export function QuickstartModal({
  open,
  mfaEnabled,
  casCount,
  certsCount,
  targetsCount,
  onNavigate,
  onClose,
}: Props) {
  const { t } = useI18n();
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [goals, setGoals] = useState<QuickstartGoal[]>(["public_ssl", "internal_pki"]);

  if (!open) return null;

  function toggleGoal(g: QuickstartGoal) {
    setGoals((prev) => (prev.includes(g) ? prev.filter((x) => x !== g) : [...prev, g]));
  }

  function jump(tab: "public_acme" | "pki" | "ad_enroll" | "targets" | "monitoring" | "firewall" | "account" | "system") {
    onNavigate(tab);
    onClose(false);
  }

  const stepsNav: [1 | 2 | 3 | 4, string][] = [
    [1, t("quickstart.n1ChooseGoal")],
    [2, t("quickstart.n2SecurityBasics")],
    [3, t("quickstart.n3ConfigurePkiDns")],
    [4, t("quickstart.n4RolloutFirewall")],
  ];

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-3xl rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Compass className="w-5 h-5 text-sky-500" />
            <div>
              <h2 className="text-base font-bold">{t("quickstart.autocertQuickstartWizard")}</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {t("quickstart.stepStepReadyUse")}
              </p>
            </div>
          </div>
          <button
            onClick={() => onClose(true)}
            className="p-2 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Stepper */}
        <div className="px-6 py-3 bg-slate-50 dark:bg-slate-950/70 border-b border-slate-200 dark:border-slate-800 grid grid-cols-2 sm:grid-cols-4 gap-2">
          {stepsNav.map(([num, title]) => (
            <button
              key={num}
              onClick={() => setStep(num)}
              className={`px-3 py-2 rounded-xl text-xs font-semibold text-left transition cursor-pointer ${
                step === num
                  ? "bg-sky-600 text-white"
                  : num < step
                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                  : "bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-800"
              }`}
            >
              {title}
            </button>
          ))}
        </div>

        {/* Body */}
        <div className="p-6 overflow-y-auto space-y-5 flex-1">
          {step === 1 && (
            <div className="space-y-4">
              <div>
                <h3 className="text-base font-bold">
                  {t("quickstart.n1WhatDoWant")}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {t("quickstart.selectOneMoreGoals")}
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  {
                    id: "public_ssl" as QuickstartGoal,
                    icon: <Globe className="w-4 h-4 text-sky-500" />,
                    title: t("quickstart.publicWildcardSslCertificates"),
                    desc: t("quickstart.letSEncryptZerossl"),
                  },
                  {
                    id: "internal_pki" as QuickstartGoal,
                    icon: <Award className="w-4 h-4 text-emerald-500" />,
                    title: t("quickstart.internalCorporatePkiDevices"),
                    desc: t("quickstart.ownRootSubCa"),
                  },
                  {
                    id: "win_ad" as QuickstartGoal,
                    icon: <Laptop className="w-4 h-4 text-purple-500" />,
                    title: t("quickstart.windowsAdAutoEnrollment"),
                    desc: t("quickstart.gpoRolloutDomainComputers"),
                  },
                  {
                    id: "rollout_monitor" as QuickstartGoal,
                    icon: <ServerCog className="w-4 h-4 text-amber-500" />,
                    title: t("quickstart.automatedRolloutMonitoring"),
                    desc: t("quickstart.fortigateProxmoxVcenterNginx"),
                  },
                ].map((opt) => {
                  const selected = goals.includes(opt.id);
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => toggleGoal(opt.id)}
                      className={`p-4 rounded-xl border text-left transition cursor-pointer space-y-1.5 ${
                        selected
                          ? "bg-sky-50 dark:bg-sky-950/40 border-sky-500 ring-1 ring-sky-500/40"
                          : "bg-slate-50 dark:bg-slate-950 border-slate-200 dark:border-slate-800"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="flex items-center gap-2 text-sm font-bold">
                          {opt.icon} {opt.title}
                        </span>
                        {selected && <CheckCircle2 className="w-4 h-4 text-sky-500 shrink-0" />}
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400">{opt.desc}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <h3 className="text-base font-bold">
                {t("quickstart.n2VerifySecuritySystem")}
              </h3>
              <div className="space-y-2.5 text-xs">
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{t("quickstart.n21UpdateAdmin")}</div>
                    <div className="text-slate-500">
                      {mfaEnabled ? t("quickstart.statusTotpMfaActive") : t("quickstart.recommendedChangeInitialPassword")}
                    </div>
                  </div>
                  <button
                    onClick={() => jump("account")}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer"
                  >
                    {t("quickstart.openAccountMfa")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{t("quickstart.n22ConfigureModules")}</div>
                    <div className="text-slate-500">
                      {t("quickstart.disableUnusedPkiModules")}
                    </div>
                  </div>
                  <button
                    onClick={() => jump("system")}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer"
                  >
                    {t("quickstart.openSystemAudit")}
                  </button>
                </div>
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <h3 className="text-base font-bold">
                {t("quickstart.n3ConfigureSelectedPki")}
              </h3>
              <div className="space-y-2.5 text-xs">
                {goals.includes("public_ssl") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">{t("quickstart.n31AddDns")}</div>
                      <div className="text-slate-500">{t("quickstart.configureCloudflareHetznerInfomaniak")}</div>
                    </div>
                    <button onClick={() => jump("public_acme")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {t("common.publicSslDns")}
                    </button>
                  </div>
                )}

                {goals.includes("internal_pki") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">
                        {t("quickstart.n32CreateInternal")} ({casCount} CAs, {certsCount} Certs)
                      </div>
                      <div className="text-slate-500">{t("quickstart.createInternalRootCa")}</div>
                    </div>
                    <button onClick={() => jump("pki")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {t("common.internalCa")}
                    </button>
                  </div>
                )}

                {goals.includes("win_ad") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">{t("quickstart.n33EnableWindows")}</div>
                      <div className="text-slate-500">{t("quickstart.enableWinCa8445")}</div>
                    </div>
                    <button onClick={() => jump("ad_enroll")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {t("common.windowsAdGpo")}
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <h3 className="text-base font-bold">
                {t("quickstart.n4TargetsMonitoringFirewall")}
              </h3>
              <div className="space-y-2.5 text-xs">
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">
                      {t("quickstart.n41ConnectTargets")} ({targetsCount})
                    </div>
                    <div className="text-slate-500">{t("quickstart.connectFortigateProxmoxVmware")}</div>
                  </div>
                  <button onClick={() => jump("targets")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                    {t("common.rolloutAgents")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{t("quickstart.n42TlsEndpoints")}</div>
                    <div className="text-slate-500">{t("quickstart.backgroundSchedulerAutomaticallyProbes")}</div>
                  </div>
                  <button onClick={() => jump("monitoring")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                    {t("common.monitoringSso")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-emerald-600" />
                      {t("quickstart.n43ReviewFirewall")}
                    </div>
                    <div className="text-slate-600 dark:text-slate-400">{t("quickstart.requiredInboundOutboundRules")}</div>
                  </div>
                  <button onClick={() => jump("firewall")} className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold shrink-0 cursor-pointer">
                    {t("common.firewallMatrix")}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3 bg-slate-50 dark:bg-slate-950/60">
          <button
            type="button"
            onClick={() => onClose(true)}
            className="text-xs font-semibold text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
          >
            {t("quickstart.donTShowAutomatically")}
          </button>
          <div className="flex items-center gap-2">
            {step > 1 && (
              <button
                type="button"
                onClick={() => setStep((s) => (s - 1) as 1 | 2 | 3 | 4)}
                className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
              >
                {t("quickstart.back")}
              </button>
            )}
            {step < 4 ? (
              <button
                type="button"
                onClick={() => setStep((s) => (s + 1) as 1 | 2 | 3 | 4)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("quickstart.next")} <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onClose(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" /> {t("quickstart.finishQuickstart")}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
