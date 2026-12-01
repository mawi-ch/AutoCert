import React, { useEffect, useState } from "react";
import { Copy, Download, Laptop, Power, ShieldCheck } from "lucide-react";
import { CAItem, apiRequest, downloadAuthorizedFile } from "./api";
import { Lang, tr } from "./i18n";

interface Props {
  tenantId: string;
  lang?: Lang;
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

export function ADAutoEnrollmentView({ tenantId, lang = "de", isSuperAdmin, cas, onFirewallChange, pushToast }: Props) {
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
    setBusy(true);
    try {
      const out = await apiRequest<{ win_ca_enabled: boolean }>("/api/v1/system/modules", {
        method: "POST",
        body: { win_ca_enabled: nextEnabled },
      });
      setCfg((prev) => (prev ? { ...prev, win_ca_enabled: out.win_ca_enabled } : prev));
      pushToast(
        "ok",
        out.win_ca_enabled
          ? "Windows-CA Modul auf Port :8445 aktiviert!"
          : "Windows-CA Modul auf Port :8445 deaktiviert."
      );
      onFirewallChange?.(`Windows-CA Port :8445 (${out.win_ca_enabled ? "EIN" : "AUS"})`);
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
      pushToast("ok", tr(lang, "AD Auto-Enrollment Konfiguration gespeichert.", "AD Auto-Enrollment configuration saved."));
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
              {tr(lang, "Modulare Windows-CA / AD Auto-Enrollment Engine", "Modular Windows CA / AD Auto-Enrollment Engine")} (Port {cfg?.win_ca_listen_addr || ":8445"})
            </h3>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                cfg?.win_ca_enabled
                  ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                  : "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
              }`}
            >
              {cfg?.win_ca_enabled ? tr(lang, "AKTIV", "ACTIVE") : tr(lang, "DEAKTIVIERT", "DISABLED")}
            </span>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {tr(
              lang,
              `Isoliert auf eigenem 4. HTTPS-Listener (${cfg?.win_ca_listen_addr || ":8445"}). Bietet natives Microsoft MS-XCEP/MS-WSTEP (CEP/CES) sowie GPO-basiertes Computer- & User-Auto-Enrollment inkl. Strong-SID-Mapping (KB5014754) als Ersatz für eine Microsoft Windows CA.`,
              `Isolated on a dedicated 4th HTTPS listener (${cfg?.win_ca_listen_addr || ":8445"}). Provides native Microsoft MS-XCEP/MS-WSTEP (CEP/CES) and GPO-based Computer & User auto-enrollment with Strong SID Mapping (KB5014754) replacing Windows AD CS.`
            )}
          </p>
        </div>

        {isSuperAdmin && cfg && (
          <div className="flex gap-2">
            <button
              onClick={() => handleToggleModule(true)}
              disabled={busy || cfg.win_ca_enabled}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" /> {tr(lang, "Modul EINSCHALTEN", "ENABLE Module")}
            </button>
            <button
              onClick={() => handleToggleModule(false)}
              disabled={busy || !cfg.win_ca_enabled}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
            >
              <Power className="w-3.5 h-3.5" /> {tr(lang, "Modul AUSSCHALTEN", "DISABLE Module")}
            </button>
          </div>
        )}
      </div>

      {/* Grafische Architektur: Windows AD Auto-Enrollment */}
      <div className="p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold flex items-center gap-2">
            <Laptop className="w-4 h-4 text-sky-500" />
            {tr(lang, "Ablauf: Windows AD Auto-Enrollment per GPO", "Flow: Windows AD Auto-Enrollment via GPO")}
          </h3>
          <span className="px-2.5 py-1 rounded-full text-[11px] font-semibold bg-sky-500/15 text-sky-700 dark:text-sky-300">
            MS-XCEP / MS-WSTEP ({cfg?.win_ca_listen_addr || ":8445"})
          </span>
        </div>
        <div className="overflow-x-auto">
          <svg viewBox="0 0 920 135" className="w-full min-w-[660px] h-auto select-none">
            <defs>
              <marker id="adArr" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
                <path d="M0,0 L7,3.5 L0,7 Z" fill="#0284c7" />
              </marker>
            </defs>
            <rect x="12" y="18" width="250" height="98" rx="12" className="fill-slate-100 dark:fill-slate-950 stroke-slate-300 dark:stroke-slate-700" strokeWidth="1.5" />
            <text x="28" y="42" className="fill-slate-800 dark:fill-slate-100 text-[12px] font-bold">{tr(lang, "1. Active Directory & GPO", "1. Active Directory & GPO")}</text>
            <text x="28" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• NTAuthCertificates + Root CA</text>
            <text x="28" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {tr(lang, "GPO verteilt CEP/CES-Policy URL", "GPO pushes CEP/CES policy URL")}</text>
            <text x="28" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">Deploy-AutoCertGPO.ps1</text>

            <rect x="335" y="18" width="250" height="98" rx="12" className="fill-emerald-50/70 dark:fill-emerald-950/20 stroke-emerald-500/70" strokeWidth="1.5" />
            <text x="351" y="42" className="fill-emerald-800 dark:fill-emerald-300 text-[12px] font-bold">{tr(lang, "2. Windows Clients / User / DCs", "2. Windows Clients / Users / DCs")}</text>
            <text x="351" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {tr(lang, "Pollen Policies via MS-XCEP", "Poll policies via MS-XCEP")}</text>
            <text x="351" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {tr(lang, "Senden CSR via MS-WSTEP / JSON", "Submit CSR via MS-WSTEP / JSON")}</text>
            <text x="351" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">802.1X · LDAPS · S/MIME · EFS</text>

            <rect x="658" y="18" width="248" height="98" rx="12" className="fill-sky-50 dark:fill-sky-950/30 stroke-sky-500" strokeWidth="1.6" />
            <text x="674" y="42" className="fill-sky-800 dark:fill-sky-200 text-[12px] font-bold">{tr(lang, "3. AutoCert Win-CA", "3. AutoCert Win-CA")} ({cfg?.win_ca_listen_addr || ":8445"})</text>
            <text x="674" y="61" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {tr(lang, "Signiert mit Issuing Sub-CA", "Signs with Issuing Sub-CA")}</text>
            <text x="674" y="78" className="fill-slate-700 dark:fill-slate-300 text-[10px]">• {tr(lang, "Bettet Strong-SID (KB5014754) ein", "Embeds Strong SID (KB5014754)")}</text>
            <text x="674" y="96" className="fill-slate-500 dark:fill-slate-400 text-[10px]">• {tr(lang, "Prüft CRL/OCSP auf :8080", "Serves CRL/OCSP on :8080")}</text>

            <line x1="262" y1="67" x2="331" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#adArr)" />
            <line x1="585" y1="67" x2="654" y2="67" stroke="#0284c7" strokeWidth="2" markerEnd="url(#adArr)" />
          </svg>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Konfiguration */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-500" /> {tr(lang, "AD-Vorlagen & Provisioner-Zugang", "AD Templates & Provisioner Access")}
          </h3>
          {cfg && (
            <form onSubmit={handleSaveConfig} className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">{tr(lang, "Ausstellende Issuing Sub-CA *", "Issuing Sub-CA *")}</label>
                <select
                  value={cfg.issuing_ca_id}
                  onChange={(e) => setCfg({ ...cfg, issuing_ca_id: e.target.value })}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">{tr(lang, "— Aktive Issuing Sub-CA wählen —", "— Select Active Issuing Sub-CA —")}</option>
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
                    onChange={(e) => setCfg({ ...cfg, allow_computer_template: e.target.checked })}
                  />
                  {tr(lang, "Vorlage: AutoCert-Computer (ServerAuth + ClientAuth, 802.1X)", "Template: AutoCert-Computer (ServerAuth + ClientAuth, 802.1X)")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_user_template}
                    onChange={(e) => setCfg({ ...cfg, allow_user_template: e.target.checked })}
                  />
                  {tr(lang, "Vorlage: AutoCert-User (ClientAuth + S/MIME + EFS + UPN)", "Template: AutoCert-User (ClientAuth + S/MIME + EFS + UPN)")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_dc_template}
                    onChange={(e) => setCfg({ ...cfg, allow_dc_template: e.target.checked })}
                  />
                  {tr(lang, "Vorlage: AutoCert-DomainController (LDAPS + KDC + SmartCard)", "Template: AutoCert-DomainController (LDAPS + KDC + SmartCard)")}
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-semibold text-sky-700 dark:text-sky-300 pt-1">
                  <input
                    type="checkbox"
                    checked={cfg.embed_sid_extension}
                    onChange={(e) => setCfg({ ...cfg, embed_sid_extension: e.target.checked })}
                  />
                  {tr(
                    lang,
                    "Microsoft Strong Certificate Mapping SID (OID 1.3.6.1.4.1.311.25.2 / KB5014754) einbetten",
                    "Embed Microsoft Strong Certificate Mapping SID (OID 1.3.6.1.4.1.311.25.2 / KB5014754)"
                  )}
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium mb-1">{tr(lang, "Gültigkeit (Tage)", "Validity (Days)")}</label>
                  <input
                    type="number"
                    value={cfg.validity_days}
                    onChange={(e) => setCfg({ ...cfg, validity_days: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">{tr(lang, "Provisioner Benutzername", "Provisioner Username")}</label>
                  <input
                    value={cfg.provisioner_user}
                    onChange={(e) => setCfg({ ...cfg, provisioner_user: e.target.value })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  {tr(lang, "Provisioner Passwort", "Provisioner Password")}{" "}
                  {cfg.has_provisioner_pass ? tr(lang, "(gesetzt – leer lassen zum Beibehalten)", "(set — leave blank to keep)") : "*"}
                </label>
                <input
                  type="password"
                  value={provPass}
                  onChange={(e) => setProvPass(e.target.value)}
                  placeholder={tr(lang, "Starkes GPO/CEP-Passwort setzen", "Set strong GPO/CEP password")}
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>

              <button
                type="submit"
                disabled={busy || !isSuperAdmin}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                {tr(lang, "AD Auto-Enrollment Konfiguration speichern", "Save AD Auto-Enrollment Configuration")}
              </button>
            </form>
          )}
        </div>

        {/* GPO Export & CEP/CES URLs */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold">{tr(lang, "GPO-Deployment & Windows CEP/CES Endpunkte", "GPO Deployment & Windows CEP/CES Endpoints")}</h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            {tr(
              lang,
              "Das PowerShell-Paket veröffentlicht automatisch die Root- & Issuing-Sub-CA in NTAuthCertificates im Active Directory und richtet das Computer-/User-Auto-Enrollment über Port 8445 ein.",
              "The PowerShell package automatically publishes Root & Issuing Sub-CA into Active Directory NTAuthCertificates and configures Computer/User auto-enrollment via port 8445."
            )}
          </p>

          {cfg && (
            <div className="space-y-2.5 text-xs">
              {[
                ["MS-XCEP Policy URL (CEP)", cfg.cep_url],
                ["MS-WSTEP Enrollment URL (CES)", cfg.ces_url],
                ["GPO JSON Enrollment URL", cfg.gpo_enroll_url],
              ].map(([lbl, val]) => (
                <div key={lbl} className="p-3 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800">
                  <div className="text-[11px] font-semibold text-slate-500 mb-1">{lbl}</div>
                  <div className="flex items-center justify-between gap-2">
                    <code className="font-mono text-sky-700 dark:text-sky-300 break-all">{val}</code>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(val);
                        pushToast("ok", tr(lang, "URL kopiert.", "URL copied."));
                      }}
                      className="p-1.5 rounded-lg bg-slate-200 dark:bg-slate-800 cursor-pointer shrink-0"
                    >
                      <Copy className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          <button
            onClick={() =>
              downloadAuthorizedFile("/api/v1/ad/enrollment/gpo-script", "Deploy-AutoCertGPO.ps1").catch((err) =>
                pushToast("err", (err as Error).message)
              )
            }
            disabled={!cfg?.issuing_ca_id}
            className="w-full inline-flex items-center justify-center gap-2 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
          >
            <Download className="w-4 h-4" /> {tr(lang, "Deploy-AutoCertGPO.ps1 herunterladen", "Download Deploy-AutoCertGPO.ps1")}
          </button>
        </div>
      </div>
    </div>
  );
}
