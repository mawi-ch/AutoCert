import React, { useState } from "react";
import { ArrowRight, CheckCircle2, Compass, Globe, Award, Laptop, ServerCog, ShieldCheck, X } from "lucide-react";
import { Lang, tr } from "./i18n";

export type QuickstartGoal = "public_ssl" | "internal_pki" | "win_ad" | "rollout_monitor";

interface Props {
  open: boolean;
  lang?: Lang;
  mfaEnabled: boolean;
  casCount: number;
  certsCount: number;
  targetsCount: number;
  onNavigate: (tab: "public_acme" | "pki" | "ad_enroll" | "targets" | "monitoring" | "firewall" | "account" | "system") => void;
  onClose: (markDone: boolean) => void;
}

export function QuickstartModal({
  open,
  lang = "de",
  mfaEnabled,
  casCount,
  certsCount,
  targetsCount,
  onNavigate,
  onClose,
}: Props) {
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
    [1, tr(lang, "1. Ziel wählen", "1. Choose Goal")],
    [2, tr(lang, "2. Sicherheit & Basis", "2. Security & Basics")],
    [3, tr(lang, "3. PKI / DNS einrichten", "3. Configure PKI / DNS")],
    [4, tr(lang, "4. Rollout & Firewall", "4. Rollout & Firewall")],
  ];

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-3xl rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <Compass className="w-5 h-5 text-sky-500" />
            <div>
              <h2 className="text-base font-bold">{tr(lang, "AutoCert Quickstart-Assistent", "AutoCert Quickstart Wizard")}</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {tr(lang, "Schritt-für-Schritt zur einsatzbereiten PKI- & Zertifikats-Automatisierung", "Step-by-step to ready-to-use PKI & certificate automation")}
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
                  {tr(lang, "1. Was möchtest du mit AutoCert umsetzen?", "1. What do you want to set up with AutoCert?")}
                </h3>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {tr(lang, "Wähle ein oder mehrere Ziele – wir zeigen dir danach genau die passenden Schritte.", "Select one or more goals — we will tailor the next steps accordingly.")}
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {[
                  {
                    id: "public_ssl" as QuickstartGoal,
                    icon: <Globe className="w-4 h-4 text-sky-500" />,
                    title: tr(lang, "Öffentliche Wildcard-/SSL-Zertifikate", "Public Wildcard / SSL Certificates"),
                    desc: tr(lang, "Let's Encrypt / ZeroSSL per DNS-01 (ohne eingehende Ports)", "Let's Encrypt / ZeroSSL via DNS-01 (zero inbound ports)"),
                  },
                  {
                    id: "internal_pki" as QuickstartGoal,
                    icon: <Award className="w-4 h-4 text-emerald-500" />,
                    title: tr(lang, "Interne Firmen-PKI & Geräte", "Internal Corporate PKI & Devices"),
                    desc: tr(lang, "Eigene Root-/Sub-CA (oder XCA/AD CS), interner ACME & CRL", "Own Root/Sub-CA (or XCA/AD CS), internal ACME & CRL"),
                  },
                  {
                    id: "win_ad" as QuickstartGoal,
                    icon: <Laptop className="w-4 h-4 text-purple-500" />,
                    title: tr(lang, "Windows AD Auto-Enrollment", "Windows AD Auto-Enrollment"),
                    desc: tr(lang, "GPO-Rollout für Domain-Computer & User auf Port :8445", "GPO rollout for domain computers & users on port :8445"),
                  },
                  {
                    id: "rollout_monitor" as QuickstartGoal,
                    icon: <ServerCog className="w-4 h-4 text-amber-500" />,
                    title: tr(lang, "Automatisierter Rollout & Monitoring", "Automated Rollout & Monitoring"),
                    desc: tr(lang, "FortiGate, Proxmox, vCenter, NGINX, Agenten & M365-Alarme", "FortiGate, Proxmox, vCenter, NGINX, agents & M365 alerts"),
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
                {tr(lang, "2. Sicherheit & System-Basis prüfen", "2. Verify Security & System Basics")}
              </h3>
              <div className="space-y-2.5 text-xs">
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{tr(lang, "2.1 Admin-Passwort & TOTP-MFA aktivieren", "2.1 Update Admin Password & Enable TOTP MFA")}</div>
                    <div className="text-slate-500">
                      {mfaEnabled ? tr(lang, "Status: TOTP-MFA ist aktiv ✓", "Status: TOTP MFA is active ✓") : tr(lang, "Empfohlen: Initial-Passwort ändern und Authenticator-App koppeln.", "Recommended: Change initial password and bind an authenticator app.")}
                    </div>
                  </div>
                  <button
                    onClick={() => jump("account")}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer"
                  >
                    {tr(lang, "Zu Konto & MFA", "Open Account & MFA")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{tr(lang, "2.2 Module, Basis-Domain & Ports festlegen", "2.2 Configure Modules, Base Domain & Ports")}</div>
                    <div className="text-slate-500">
                      {tr(lang, "Nicht benötigte PKI-Module ausschalten und Basis-Domain (z. B. pki.example.com) setzen.", "Disable unused PKI modules and set your base domain (e.g. pki.example.com).")}
                    </div>
                  </div>
                  <button
                    onClick={() => jump("system")}
                    className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer"
                  >
                    {tr(lang, "Zu System & Audit", "Open System & Audit")}
                  </button>
                </div>
              </div>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <h3 className="text-base font-bold">
                {tr(lang, "3. Ausgewählte PKI- & DNS-Module einrichten", "3. Configure Selected PKI & DNS Modules")}
              </h3>
              <div className="space-y-2.5 text-xs">
                {goals.includes("public_ssl") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">{tr(lang, "3.1 DNS-01 Provider & Let's Encrypt Account anlegen", "3.1 Add DNS-01 Provider & Let's Encrypt Account")}</div>
                      <div className="text-slate-500">{tr(lang, "Cloudflare, Hetzner, Infomaniak oder CNAME-Delegation konfigurieren und erstes Zertifikat bestellen.", "Configure Cloudflare, Hetzner, Infomaniak, or CNAME delegation and order your first certificate.")}</div>
                    </div>
                    <button onClick={() => jump("public_acme")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {tr(lang, "Öffentl. SSL / DNS", "Public SSL / DNS")}
                    </button>
                  </div>
                )}

                {goals.includes("internal_pki") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">
                        {tr(lang, "3.2 Interne Root-CA & Issuing Sub-CA erstellen", "3.2 Create Internal Root CA & Issuing Sub-CA")} ({casCount} CAs, {certsCount} Certs)
                      </div>
                      <div className="text-slate-500">{tr(lang, "Eigene Root-CA anlegen oder Sub-CA-CSR über XCA / OpenSSL / AD CS signieren.", "Create an internal Root CA or sign a Sub-CA CSR via XCA / OpenSSL / AD CS.")}</div>
                    </div>
                    <button onClick={() => jump("pki")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {tr(lang, "Interne CA", "Internal CA")}
                    </button>
                  </div>
                )}

                {goals.includes("win_ad") && (
                  <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm">{tr(lang, "3.3 Windows AD Auto-Enrollment aktivieren", "3.3 Enable Windows AD Auto-Enrollment")}</div>
                      <div className="text-slate-500">{tr(lang, "Win-CA (:8445) einschalten, Sub-CA zuweisen und Deploy-AutoCertGPO.ps1 herunterladen.", "Enable Win-CA (:8445), assign Sub-CA, and download Deploy-AutoCertGPO.ps1.")}</div>
                    </div>
                    <button onClick={() => jump("ad_enroll")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                      {tr(lang, "Windows AD / GPO", "Windows AD / GPO")}
                    </button>
                  </div>
                )}
              </div>
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <h3 className="text-base font-bold">
                {tr(lang, "4. Zielsysteme, Monitoring & Firewall-Matrix", "4. Targets, Monitoring & Firewall Matrix")}
              </h3>
              <div className="space-y-2.5 text-xs">
                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">
                      {tr(lang, "4.1 Zielsysteme & Agenten anbinden", "4.1 Connect Targets & Agents")} ({targetsCount})
                    </div>
                    <div className="text-slate-500">{tr(lang, "FortiGate, Proxmox, VMware vCenter, NGINX oder Site-Relay-Agent verknüpfen.", "Connect FortiGate, Proxmox, VMware vCenter, NGINX, or a Site-Relay agent.")}</div>
                  </div>
                  <button onClick={() => jump("targets")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                    {tr(lang, "Rollout & Agenten", "Rollout & Agents")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm">{tr(lang, "4.2 TLS-Endpunkte & Alarme (Teams / M365 Graph / SMTP)", "4.2 TLS Endpoints & Alerts (Teams / M365 Graph / SMTP)")}</div>
                    <div className="text-slate-500">{tr(lang, "Der Hintergrund-Scheduler prüft alle überwachten Endpunkte automatisch.", "The background scheduler automatically probes all monitored endpoints.")}</div>
                  </div>
                  <button onClick={() => jump("monitoring")} className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold shrink-0 cursor-pointer">
                    {tr(lang, "Monitoring & SSO", "Monitoring & SSO")}
                  </button>
                </div>

                <div className="p-4 rounded-xl bg-emerald-50/70 dark:bg-emerald-950/20 border border-emerald-200 dark:border-emerald-800 flex items-center justify-between gap-3">
                  <div>
                    <div className="font-semibold text-sm flex items-center gap-1.5">
                      <ShieldCheck className="w-4 h-4 text-emerald-600" />
                      {tr(lang, "4.3 Firewall-Regeln prüfen & CSV exportieren", "4.3 Review Firewall Rules & Export CSV")}
                    </div>
                    <div className="text-slate-600 dark:text-slate-400">{tr(lang, "Alle benötigten ein- und ausgehenden Ports stehen als Grafik & CSV bereit.", "All required inbound & outbound rules are ready as a diagram and CSV.")}</div>
                  </div>
                  <button onClick={() => jump("firewall")} className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold shrink-0 cursor-pointer">
                    {tr(lang, "Firewall-Matrix", "Firewall Matrix")}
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
            {tr(lang, "Nicht mehr automatisch zeigen", "Don't show automatically again")}
          </button>
          <div className="flex items-center gap-2">
            {step > 1 && (
              <button
                type="button"
                onClick={() => setStep((s) => (s - 1) as 1 | 2 | 3 | 4)}
                className="px-3.5 py-2 rounded-xl border border-slate-300 dark:border-slate-700 text-xs font-semibold cursor-pointer"
              >
                {tr(lang, "Zurück", "Back")}
              </button>
            )}
            {step < 4 ? (
              <button
                type="button"
                onClick={() => setStep((s) => (s + 1) as 1 | 2 | 3 | 4)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                {tr(lang, "Weiter", "Next")} <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={() => onClose(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold cursor-pointer"
              >
                <CheckCircle2 className="w-3.5 h-3.5" /> {tr(lang, "Quickstart abschliessen", "Finish Quickstart")}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
