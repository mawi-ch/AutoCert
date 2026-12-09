import { useEffect, useState, type ReactNode } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  Circle,
  CircleSlash,
  RotateCcw,
  SkipForward,
  Sparkles,
} from "lucide-react";
import { apiRequest, type SystemSettingsItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { usePublicAcmeState } from "../public-acme/usePublicAcmeState";
import { PublicAcmeContext } from "../public-acme/PublicAcmeContext";
import { AcmeAccountsTab } from "../public-acme/tabs/AcmeAccountsTab";
import { DnsProvidersTab } from "../public-acme/tabs/DnsProvidersTab";
import { OrderCertificateTab } from "../public-acme/tabs/OrderCertificateTab";
import { usePkiState } from "../pki/usePkiState";
import { PkiContext } from "../pki/PkiContext";
import { PkiRootTab } from "../pki/tabs/PkiRootTab";
import { PkiSubCaTab } from "../pki/tabs/PkiSubCaTab";
import { PkiOverviewTab } from "../pki/tabs/PkiOverviewTab";
import { RootBackupModal } from "../pki/RootBackupModal";
import { ClientAccessView } from "../client-access/ClientAccessView";
import { useMonitoringState } from "../monitoring/useMonitoringState";
import { MonitoringContext } from "../monitoring/MonitoringContext";
import { AlertsTab } from "../monitoring/tabs/AlertsTab";
import { Field } from "../../components/Field";
import { Callout } from "../../components/Callout";
import {
  crlBaseConfigured,
  hostConfigured,
  modulesReviewedKey,
  useOnboarding,
  type Step,
  type StepId,
  type TrackId,
} from "./useOnboarding";

const card =
  "p-5 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800";

function PublicAcmeStep({ children }: { children: ReactNode }) {
  const { selectedTenantId, token, pushToast, loadTenantScopedData } = useApp();
  const state = usePublicAcmeState({
    tenantId: selectedTenantId,
    onChanged: () => void loadTenantScopedData(selectedTenantId, token),
    pushToast,
  });
  return (
    <PublicAcmeContext.Provider value={state}>
      {children}
    </PublicAcmeContext.Provider>
  );
}

function PkiStep({ children }: { children: ReactNode }) {
  const state = usePkiState();
  return (
    <PkiContext.Provider value={state}>
      {children}
      <RootBackupModal />
    </PkiContext.Provider>
  );
}

function AlertingStep() {
  const {
    me,
    selectedTenantId,
    tenants,
    certs,
    token,
    pushToast,
    loadTenantScopedData,
    notifyFirewallChange,
  } = useApp();
  const state = useMonitoringState({
    tenantId: selectedTenantId,
    isSuperAdmin: me?.global_role === "GlobalSuperAdmin",
    tenants,
    certs,
    onRefresh: () => loadTenantScopedData(selectedTenantId, token),
    onFirewallChange: notifyFirewallChange,
    pushToast,
  });
  return (
    <MonitoringContext.Provider value={state}>
      <AlertsTab />
    </MonitoringContext.Provider>
  );
}

/** Grundeinrichtung: Server-Adresse, CRL-/OCSP-Basis-URL und Module. Speichert über die Systemeinstellungen (nur Superadmin). */
function BasicStep({
  id,
  onSaved,
}: {
  id: "address" | "crlBase" | "modules";
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const { sysSettings, setSysSettings, busy, setBusy, pushToast } = useApp();
  const host =
    sysSettings && hostConfigured(sysSettings.base_domain)
      ? sysSettings.base_domain
      : "";
  const [address, setAddress] = useState(host);
  // Vorschlag aus der Server-Adresse, solange die CRL-Basis noch auf localhost zeigt.
  const [url, setUrl] = useState(
    sysSettings && crlBaseConfigured(sysSettings.public_crl_base_url)
      ? sysSettings.public_crl_base_url
      : host
        ? `http://${host}:8080`
        : "",
  );
  const [pkiOn, setPkiOn] = useState(sysSettings?.internal_pki_enabled ?? true);
  const [acmeOn, setAcmeOn] = useState(
    sysSettings?.public_acme_enabled ?? true,
  );
  if (!sysSettings)
    return <p className="text-sm">{t("wizard.crlBaseAskSuperadmin")}</p>;
  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!sysSettings) return;
    const patch: Partial<SystemSettingsItem> =
      id === "address"
        ? { base_domain: address.trim() }
        : id === "crlBase"
          ? { public_crl_base_url: url.trim() }
          : { internal_pki_enabled: pkiOn, public_acme_enabled: acmeOn };
    setBusy(true);
    try {
      const out = await apiRequest<{ settings: SystemSettingsItem }>(
        "/api/v1/system/settings",
        {
          method: "PUT",
          body: { ...sysSettings, ...patch },
        },
      );
      setSysSettings(out.settings);
      if (id === "modules") localStorage.setItem(modulesReviewedKey, "1");
      pushToast("ok", t("wizard.settingsSaved"));
      onSaved();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const input =
    "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono";
  const check = "flex items-start gap-2.5 text-sm cursor-pointer";
  return (
    <form onSubmit={save} className={`${card} space-y-3 max-w-2xl`}>
      {id === "address" && (
        <>
          <Field
            label={t("wizard.addressLabel")}
            hint={t("wizard.addressHint")}
          >
            <input
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              required
              placeholder={t("wizard.addressPlaceholder")}
              className={input}
            />
          </Field>
          {!hostConfigured(address) && (
            <p className="text-xs text-amber-700 dark:text-amber-300">
              {t("wizard.addressLocalhost")}
            </p>
          )}
        </>
      )}
      {id === "crlBase" && (
        <>
          <Field label={t("wizard.crlBaseLabel")}>
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              required
              type="url"
              placeholder={`http://${host || "pki.example.com"}:8080`}
              className={input}
            />
          </Field>
          {!crlBaseConfigured(url) && (
            <Callout tone="danger" title={t("pki.crlBaseLocalhostTitle")}>
              {t("wizard.crlBaseLocalhost")}
            </Callout>
          )}
        </>
      )}
      {id === "modules" && (
        <fieldset className="space-y-3">
          <legend className="text-xs font-medium mb-1">
            {t("wizard.modulesLegend")}
          </legend>
          <label className={check}>
            <input
              type="checkbox"
              checked={pkiOn}
              onChange={(e) => setPkiOn(e.target.checked)}
              className="mt-1"
            />
            <span>
              <span className="font-semibold">{t("common.internalCa")}</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {t("wizard.moduleInternalHint")}
              </span>
            </span>
          </label>
          <label className={check}>
            <input
              type="checkbox"
              checked={acmeOn}
              onChange={(e) => setAcmeOn(e.target.checked)}
              className="mt-1"
            />
            <span>
              <span className="font-semibold">{t("common.publicSslDns")}</span>
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {t("wizard.modulePublicHint")}
              </span>
            </span>
          </label>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            {t("wizard.modulesGuard")}
          </p>
        </fieldset>
      )}
      <button
        type="submit"
        disabled={busy}
        className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
      >
        {t("wizard.crlBaseSave")}
      </button>
    </form>
  );
}

/** Schritt-für-Schritt-Assistent je Schnellstart-Spur: #/wizard/<spur>/<schritt>. Bettet die bestehenden Formulare ein. */
export function WizardView() {
  const { t } = useI18n();
  const { subTab, navigate } = useApp();
  const { tracks, refresh, setSkipped } = useOnboarding();
  const [trackId, stepRaw] = subTab.split("/");
  const track =
    tracks.find((tr) => tr.id === (trackId as TrackId)) ?? tracks[0];
  const index = Math.min(
    Math.max(Number(stepRaw) || 0, 0),
    track.steps.length - 1,
  );
  const step = track.steps[index];
  useEffect(refresh, [refresh, subTab]);

  const help: Record<StepId, string> = {
    account: t("wizard.helpAccount"),
    dns: t("wizard.helpDns"),
    order: t("wizard.helpOrder"),
    deploy: t("wizard.helpDeploy"),
    address: t("wizard.helpAddress"),
    crlBase: t("wizard.helpCrlBase"),
    modules: t("wizard.helpModules"),
    root: t("wizard.helpRoot"),
    subCa: t("wizard.helpSubCa"),
    clientAccess: t("wizard.helpClientAccess"),
    testCert: t("wizard.helpTestCert"),
    mfa: t("wizard.helpMfa"),
    alerting: t("wizard.helpAlerting"),
  };
  const body = (s: Step): ReactNode => {
    switch (s.id) {
      case "account":
        return (
          <PublicAcmeStep>
            <AcmeAccountsTab />
          </PublicAcmeStep>
        );
      case "dns":
        return (
          <PublicAcmeStep>
            <DnsProvidersTab />
          </PublicAcmeStep>
        );
      case "order":
        return (
          <PublicAcmeStep>
            <OrderCertificateTab />
          </PublicAcmeStep>
        );
      case "address":
      case "crlBase":
      case "modules":
        return <BasicStep key={s.id} id={s.id} onSaved={refresh} />;
      case "root":
        return (
          <PkiStep>
            <PkiRootTab />
          </PkiStep>
        );
      case "subCa":
        return (
          <PkiStep>
            <PkiSubCaTab />
          </PkiStep>
        );
      case "clientAccess":
        return <ClientAccessView />;
      case "testCert":
        return (
          <PkiStep>
            <PkiOverviewTab />
          </PkiStep>
        );
      case "alerting":
        return <AlertingStep />;
      default: // Verteilen und MFA: eigene Seiten mit mehr Kontext
        return (
          <button
            type="button"
            onClick={() => navigate(s.tab, s.sub)}
            className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
          >
            {t("wizard.openPage", { page: s.label })}
          </button>
        );
    }
  };
  const go = (i: number) => navigate("wizard", `${track.id}/${i}`);
  const last = index === track.steps.length - 1;

  return (
    <div className="space-y-5">
      <div className="min-w-0">
        <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5 break-words">
          <Sparkles
            className="w-6 h-6 text-sky-500 shrink-0"
            aria-hidden="true"
          />{" "}
          {track.title}
        </h2>
        <p className="text-sm text-slate-500 dark:text-slate-400">
          {t("wizard.stepOf", { n: index + 1, total: track.steps.length })}
        </p>
      </div>

      <ol className="flex flex-wrap gap-2" aria-label={t("wizard.steps")}>
        {track.steps.map((s, i) => (
          <li key={s.id}>
            <button
              type="button"
              onClick={() => go(i)}
              aria-current={i === index ? "step" : undefined}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full text-xs font-semibold border cursor-pointer ${
                i === index
                  ? "bg-sky-600 text-white border-sky-600"
                  : "bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 hover:border-sky-500"
              }`}
            >
              {s.done ? (
                <Check
                  className="w-3.5 h-3.5 text-emerald-500"
                  aria-hidden="true"
                />
              ) : s.skipped ? (
                <CircleSlash className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <Circle className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              {i + 1}. {s.label}
              {s.done && <span className="sr-only">{t("wizard.done")}</span>}
              {s.skipped && (
                <span className="sr-only">{t("wizard.skipped")}</span>
              )}
            </button>
          </li>
        ))}
      </ol>

      <section
        aria-labelledby="wizard-step"
        className={`${card} border-sky-500/30 bg-sky-500/5 dark:bg-sky-500/5`}
      >
        <h3 id="wizard-step" className="font-semibold flex items-center gap-2">
          {step.label}
          {step.done && (
            <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              {t("wizard.done")}
            </span>
          )}
          {step.skipped && (
            <>
              <span className="px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-500/15 text-slate-600 dark:text-slate-300">
                {t("wizard.skipped")}
              </span>
              <button
                type="button"
                onClick={() => setSkipped(track.id, step.id, false)}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg text-[11px] font-semibold text-sky-700 dark:text-sky-300 hover:bg-sky-500/10 cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" aria-hidden="true" />{" "}
                {t("wizard.resume")}
              </button>
            </>
          )}
        </h3>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-300 break-words">
          {help[step.id]}
        </p>
      </section>

      <div key={`${track.id}-${step.id}`}>{body(step)}</div>

      <div className="flex flex-wrap justify-between gap-2 pt-2 border-t border-slate-200 dark:border-slate-800">
        <button
          type="button"
          onClick={() => (index > 0 ? go(index - 1) : navigate("dashboard"))}
          className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 text-sm font-semibold cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" aria-hidden="true" />{" "}
          {index > 0 ? t("wizard.back") : t("wizard.toDashboard")}
        </button>
        <div className="flex flex-wrap gap-2">
          {!step.done && !step.skipped && (
            <button
              type="button"
              onClick={() => {
                setSkipped(track.id, step.id, true);
                if (last) navigate("dashboard");
                else go(index + 1);
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl border border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-sm font-semibold cursor-pointer"
            >
              <SkipForward className="w-4 h-4" aria-hidden="true" />{" "}
              {t("wizard.skip")}
            </button>
          )}
          <button
            type="button"
            onClick={() => (last ? navigate("dashboard") : go(index + 1))}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
          >
            {last ? t("wizard.finish") : t("wizard.next")}{" "}
            <ArrowRight className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </div>
  );
}
