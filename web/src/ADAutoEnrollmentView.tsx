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
      pushToast("ok", "AD Auto-Enrollment Konfiguration gespeichert.");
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

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Konfiguration */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-500" /> AD-Vorlagen &amp; Provisioner-Zugang
          </h3>
          {cfg && (
            <form onSubmit={handleSaveConfig} className="space-y-3">
              <div>
                <label className="block text-xs font-medium mb-1">Ausstellende Issuing Sub-CA *</label>
                <select
                  value={cfg.issuing_ca_id}
                  onChange={(e) => setCfg({ ...cfg, issuing_ca_id: e.target.value })}
                  required
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                >
                  <option value="">— Aktive Issuing Sub-CA wählen —</option>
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
                  Vorlage: AutoCert-Computer (ServerAuth + ClientAuth, 802.1X)
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_user_template}
                    onChange={(e) => setCfg({ ...cfg, allow_user_template: e.target.checked })}
                  />
                  Vorlage: AutoCert-User (ClientAuth + S/MIME + EFS + UPN)
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-medium">
                  <input
                    type="checkbox"
                    checked={cfg.allow_dc_template}
                    onChange={(e) => setCfg({ ...cfg, allow_dc_template: e.target.checked })}
                  />
                  Vorlage: AutoCert-DomainController (LDAPS + KDC + SmartCard)
                </label>
                <label className="flex items-center gap-2 cursor-pointer font-semibold text-sky-700 dark:text-sky-300 pt-1">
                  <input
                    type="checkbox"
                    checked={cfg.embed_sid_extension}
                    onChange={(e) => setCfg({ ...cfg, embed_sid_extension: e.target.checked })}
                  />
                  Microsoft Strong Certificate Mapping SID (OID 1.3.6.1.4.1.311.25.2 / KB5014754) einbetten
                </label>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium mb-1">Gültigkeit (Tage)</label>
                  <input
                    type="number"
                    value={cfg.validity_days}
                    onChange={(e) => setCfg({ ...cfg, validity_days: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium mb-1">Provisioner Benutzername</label>
                  <input
                    value={cfg.provisioner_user}
                    onChange={(e) => setCfg({ ...cfg, provisioner_user: e.target.value })}
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium mb-1">
                  Provisioner Passwort {cfg.has_provisioner_pass ? "(gesetzt – leer lassen zum Beibehalten)" : "*"}
                </label>
                <input
                  type="password"
                  value={provPass}
                  onChange={(e) => setProvPass(e.target.value)}
                  placeholder="Starkes GPO/CEP-Passwort setzen"
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
                />
              </div>

              <button
                type="submit"
                disabled={busy || !isSuperAdmin}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-sm font-semibold cursor-pointer"
              >
                AD Auto-Enrollment Konfiguration speichern
              </button>
            </form>
          )}
        </div>

        {/* GPO Export & CEP/CES URLs */}
        <div className="lg:col-span-6 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-4">
          <h3 className="text-base font-bold">GPO-Deployment &amp; Windows CEP/CES Endpunkte</h3>
          <p className="text-xs text-slate-600 dark:text-slate-400">
            Das PowerShell-Paket veröffentlicht automatisch die Root- &amp; Issuing-Sub-CA in{" "}
            <code>NTAuthCertificates</code> im Active Directory und richtet das Computer-/User-Auto-Enrollment über
            Port <code>8445</code> ein.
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
                        pushToast("ok", "URL kopiert.");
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
            <Download className="w-4 h-4" /> Deploy-AutoCertGPO.ps1 herunterladen
          </button>
        </div>
      </div>
    </div>
  );
}
