import { useCallback, useEffect, useState } from "react";
import { apiRequest, asArray, type AlertChannelConfigItem } from "../../api";
import { useApp } from "../../app/AppContext";
import type { TabKey } from "../../app/types";
import { useI18n } from "../../i18n";

export type StepId =
  | "address"
  | "modules"
  | "account"
  | "dns"
  | "order"
  | "deploy"
  | "crlBase"
  | "root"
  | "subCa"
  | "clientAccess"
  | "testCert"
  | "mfa"
  | "alerting";
export type TrackId = "basic" | "public" | "internal" | "security";
export interface Step {
  id: StepId;
  done: boolean;
  /** Bewusst übersprungen (z. B. kein Agent, keine Verteilung); zählt im Fortschritt wie erledigt. */
  skipped: boolean;
  label: string;
  /** Ziel für "Öffnen", wenn der Assistent den Schritt nicht selbst einbettet. */
  tab: TabKey;
  sub?: string;
}
export interface Track {
  id: TrackId;
  title: string;
  steps: Step[];
}

/** Die CRL-Basis-URL ist eingerichtet, sobald sie nicht mehr auf localhost zeigt. */
export const crlBaseConfigured = (url?: string) =>
  !!url && !/\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url);
/** Die Server-Adresse ist eingerichtet, sobald Clients sie auflösen können (nicht localhost). */
export const hostConfigured = (host?: string) =>
  !!host && !/^(localhost|127\.0\.0\.1|::1)$/i.test(host.trim());
/** Den Modul-Schritt gibt es nicht als Einstellung; "erledigt" merkt sich der Browser nach dem Speichern. */
export const modulesReviewedKey = "autocert.modulesReviewed";
/** Übersprungene Schritte ("spur:schritt"), pro Browser wie modulesReviewedKey. */
const skippedKey = "autocert.onboardingSkipped";
const readSkipped = (): string[] => {
  try {
    const v: unknown = JSON.parse(localStorage.getItem(skippedKey) ?? "[]");
    return Array.isArray(v)
      ? v.filter((x): x is string => typeof x === "string")
      : [];
  } catch {
    return [];
  }
};

/** Schnellstart-Spuren mit Erledigt-Status; gemeinsam für Dashboard und Assistent. */
export function useOnboarding(): {
  tracks: Track[];
  refresh: () => void;
  setSkipped: (track: TrackId, step: StepId, skip: boolean) => void;
} {
  const { t } = useI18n();
  const [skipped, setSkippedList] = useState<string[]>(readSkipped);
  const setSkipped = useCallback(
    (track: TrackId, step: StepId, skip: boolean) => {
      setSkippedList((cur) => {
        const key = `${track}:${step}`;
        const next = skip
          ? [...new Set([...cur, key])]
          : cur.filter(
              (k) => k !== key && !(step === "deploy" && k.endsWith(":deploy")),
            );
        localStorage.setItem(skippedKey, JSON.stringify(next));
        // Andere Nutzer dieses Hooks (Menü, Dashboard) sofort nachziehen.
        setTimeout(() => window.dispatchEvent(new Event(skippedKey)));
        return next;
      });
    },
    [],
  );
  useEffect(() => {
    const sync = () => setSkippedList(readSkipped());
    window.addEventListener(skippedKey, sync);
    return () => window.removeEventListener(skippedKey, sync);
  }, []);
  const { me, sys, sysSettings, selectedTenantId, cas, certs, targets } =
    useApp();
  // Mengen, die nur das Onboarding braucht; Fehler (z. B. fehlende Rechte) lassen den Schritt einfach offen.
  const [counts, setCounts] = useState({
    accounts: 0,
    providers: 0,
    eab: 0,
    alerting: false,
  });
  const refresh = useCallback(() => {
    if (!selectedTenantId) return;
    const n = (path: string, active?: (x: { revoked?: boolean }) => boolean) =>
      apiRequest<{ revoked?: boolean }[]>(path)
        .then((l) => asArray(l).filter(active ?? (() => true)).length)
        .catch(() => 0);
    const alerting = apiRequest<AlertChannelConfigItem>(
      "/api/v1/monitoring/alerts/config",
    )
      .then(
        (c) =>
          !!(
            c?.teams_webhook_url ||
            c?.ticket_hook_url ||
            (c?.smtp_host_port && asArray(c.smtp_to).length) ||
            c?.m365_enabled
          ),
      )
      .catch(() => false);
    void Promise.all([
      n("/api/v1/acme/accounts"),
      n("/api/v1/dns-providers"),
      n("/api/v1/acme/eab", (x) => !x.revoked),
      alerting,
    ]).then(([accounts, providers, eab, alerting]) =>
      setCounts({ accounts, providers, eab, alerting }),
    );
  }, [selectedTenantId]);
  useEffect(refresh, [refresh, certs.length, cas.length]);

  const deployed = targets.length > 0;
  const subCaActive = cas.some(
    (c) => c.ca_type !== "root" && c.status === "active",
  );
  const modules = sysSettings ?? sys?.modules;
  const all: (
    (Omit<Track, "steps"> & { steps: Omit<Step, "skipped">[] }) | false
  )[] = [
    // Nur Superadmins können die Grundeinrichtung speichern; andere sehen sie nicht.
    !!sysSettings && {
      id: "basic",
      title: t("dashboard.trackBasic"),
      steps: [
        {
          id: "address",
          done: hostConfigured(sysSettings.base_domain),
          label: t("dashboard.stepAddress"),
          tab: "system",
        },
        {
          id: "crlBase",
          done: crlBaseConfigured(sysSettings.public_crl_base_url),
          label: t("dashboard.stepCrlBase"),
          tab: "system",
        },
        {
          id: "modules",
          done: localStorage.getItem(modulesReviewedKey) === "1",
          label: t("dashboard.stepModules"),
          tab: "system",
        },
      ],
    },
    modules?.public_acme_enabled !== false && {
      id: "public",
      title: t("dashboard.trackPublic"),
      steps: [
        {
          id: "account",
          done: counts.accounts > 0,
          label: t("dashboard.stepAcmeAccount"),
          tab: "public_acme",
          sub: "accounts",
        },
        {
          id: "dns",
          done: counts.providers > 0,
          label: t("dashboard.stepDnsProvider"),
          tab: "public_acme",
          sub: "dns",
        },
        {
          id: "order",
          done: certs.some((c) => c.source_type === "public_acme"),
          label: t("dashboard.stepOrder"),
          tab: "public_acme",
          sub: "order",
        },
        {
          id: "deploy",
          done: deployed,
          label: t("dashboard.stepDeploy"),
          tab: "targets",
        },
      ],
    },
    modules?.internal_pki_enabled !== false && {
      id: "internal",
      title: t("dashboard.trackInternal"),
      steps: [
        {
          id: "root",
          done: cas.some((c) => c.ca_type === "root"),
          label: t("dashboard.stepRoot"),
          tab: "pki",
          sub: "root",
        },
        {
          id: "subCa",
          done: subCaActive,
          label: t("dashboard.stepSubCa"),
          tab: "pki",
          sub: "sub",
        },
        {
          id: "clientAccess",
          done: counts.eab > 0 || cas.some((c) => !!c.acme_open_access),
          label: t("dashboard.stepClientAccess"),
          tab: "client_access",
        },
        {
          id: "testCert",
          done: certs.some(
            (c) => (c.source_type || "internal_ca") === "internal_ca",
          ),
          label: t("dashboard.stepTestCert"),
          tab: "pki",
        },
        {
          id: "deploy",
          done: deployed,
          label: t("dashboard.stepDeploy"),
          tab: "targets",
        },
      ],
    },
    {
      id: "security",
      title: t("dashboard.trackSecurity"),
      steps: [
        {
          id: "mfa",
          done: Boolean(me?.totp_enabled) || me?.auth_source === "entra_oidc",
          label: t("dashboard.stepMfa"),
          tab: "account",
        },
        {
          id: "alerting",
          done: counts.alerting,
          label: t("dashboard.stepAlerting"),
          tab: "monitoring",
          sub: "alerts",
        },
      ],
    },
  ];
  const tracks = all
    .filter((tr) => tr !== false)
    .map((tr) => ({
      ...tr,
      steps: tr.steps.map((s) => ({
        ...s,
        // "deploy" steht in beiden Spuren und ist derselbe Schritt: einmal überspringen gilt für beide.
        skipped:
          !s.done &&
          (skipped.includes(`${tr.id}:${s.id}`) ||
            (s.id === "deploy" && skipped.some((k) => k.endsWith(":deploy")))),
      })),
    }));
  return { tracks, refresh, setSkipped };
}
