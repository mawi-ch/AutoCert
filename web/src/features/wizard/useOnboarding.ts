import { useCallback, useEffect, useState } from "react";
import { apiRequest, asArray, type AlertChannelConfigItem } from "../../api";
import { useApp } from "../../app/AppContext";
import type { TabKey } from "../../app/types";
import { useI18n } from "../../i18n";

export type StepId =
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
export type TrackId = "public" | "internal" | "security";
export interface Step {
  id: StepId;
  done: boolean;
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
export const crlBaseConfigured = (url?: string) => !!url && !/\/\/(localhost|127\.0\.0\.1)(:|\/|$)/.test(url);

/** Schnellstart-Spuren mit Erledigt-Status; gemeinsam für Dashboard und Assistent. */
export function useOnboarding(): { tracks: Track[]; refresh: () => void } {
  const { t } = useI18n();
  const { me, sysSettings, selectedTenantId, cas, certs, targets } = useApp();
  // Mengen, die nur das Onboarding braucht; Fehler (z. B. fehlende Rechte) lassen den Schritt einfach offen.
  const [counts, setCounts] = useState({ accounts: 0, providers: 0, eab: 0, alerting: false });
  const refresh = useCallback(() => {
    if (!selectedTenantId) return;
    const n = (path: string, active?: (x: { revoked?: boolean }) => boolean) =>
      apiRequest<{ revoked?: boolean }[]>(path)
        .then((l) => asArray(l).filter(active ?? (() => true)).length)
        .catch(() => 0);
    const alerting = apiRequest<AlertChannelConfigItem>("/api/v1/monitoring/alerts/config")
      .then((c) => !!(c?.teams_webhook_url || c?.ticket_hook_url || (c?.smtp_host_port && asArray(c.smtp_to).length) || c?.m365_enabled))
      .catch(() => false);
    void Promise.all([n("/api/v1/acme/accounts"), n("/api/v1/dns-providers"), n("/api/v1/acme/eab", (x) => !x.revoked), alerting]).then(
      ([accounts, providers, eab, alerting]) => setCounts({ accounts, providers, eab, alerting })
    );
  }, [selectedTenantId]);
  useEffect(refresh, [refresh, certs.length, cas.length]);

  const deployed = targets.length > 0;
  const subCaActive = cas.some((c) => c.ca_type !== "root" && c.status === "active");
  const tracks: Track[] = [
    {
      id: "public",
      title: t("dashboard.trackPublic"),
      steps: [
        { id: "account", done: counts.accounts > 0, label: t("dashboard.stepAcmeAccount"), tab: "public_acme", sub: "accounts" },
        { id: "dns", done: counts.providers > 0, label: t("dashboard.stepDnsProvider"), tab: "public_acme", sub: "dns" },
        { id: "order", done: certs.some((c) => c.source_type === "public_acme"), label: t("dashboard.stepOrder"), tab: "public_acme", sub: "order" },
        { id: "deploy", done: deployed, label: t("dashboard.stepDeploy"), tab: "targets" },
      ],
    },
    {
      id: "internal",
      title: t("dashboard.trackInternal"),
      steps: [
        { id: "crlBase", done: crlBaseConfigured(sysSettings?.public_crl_base_url), label: t("dashboard.stepCrlBase"), tab: "system" },
        { id: "root", done: cas.some((c) => c.ca_type === "root"), label: t("dashboard.stepRoot"), tab: "pki", sub: "setup" },
        { id: "subCa", done: subCaActive, label: t("dashboard.stepSubCa"), tab: "pki", sub: "setup" },
        {
          id: "clientAccess",
          done: counts.eab > 0 || cas.some((c) => !!c.acme_open_access),
          label: t("dashboard.stepClientAccess"),
          tab: "client_access",
        },
        { id: "testCert", done: certs.some((c) => (c.source_type || "internal_ca") === "internal_ca"), label: t("dashboard.stepTestCert"), tab: "pki" },
        { id: "deploy", done: deployed, label: t("dashboard.stepDeploy"), tab: "targets" },
      ],
    },
    {
      id: "security",
      title: t("dashboard.trackSecurity"),
      steps: [
        { id: "mfa", done: Boolean(me?.totp_enabled) || me?.auth_source === "entra_oidc", label: t("dashboard.stepMfa"), tab: "account" },
        { id: "alerting", done: counts.alerting, label: t("dashboard.stepAlerting"), tab: "monitoring", sub: "alerts" },
      ],
    },
  ];
  return { tracks, refresh };
}
