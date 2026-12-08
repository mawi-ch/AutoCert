import type { ReactNode } from "react";
import {
  Activity,
  Award,
  Database,
  FileKey2,
  Globe,
  KeyRound,
  LayoutDashboard,
  Laptop,
  Network,
  PlugZap,
  Puzzle,
  ServerCog,
  UserCheck,
  Users,
  Building2,
} from "lucide-react";
import { useI18n } from "../i18n";
import { useCan } from "../lib/permissions";
import { useApp } from "./AppContext";
import type { TabKey } from "./types";

export interface NavItem {
  id: TabKey;
  label: string;
  icon: ReactNode;
  badge?: string;
  alert?: boolean;
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

/**
 * Navigation nach Ziel: Zertifikate → Quellen (woher) → Client-Zugang (wie Clients anfragen) → Verteilung → Überwachung.
 * Badges spiegeln Modulstatus und Mengen wider.
 */
export function useNavGroups(): NavGroup[] {
  const { t } = useI18n();
  const can = useCan();
  const { me, sysSettings, cas, certs, tenants, fwHint } = useApp();
  const isSuperAdmin = me?.global_role === "GlobalSuperAdmin";
  const icon = "w-4 h-4";
  const off = t("app.off");
  const groups: NavGroup[] = [
    {
      title: t("app.overview"),
      items: [{ id: "dashboard", label: t("app.dashboardStatus"), icon: <LayoutDashboard className={icon} /> }],
    },
    {
      title: t("app.navCertificates"),
      items: [{ id: "vault", label: t("vault.certificatesTitle"), icon: <FileKey2 className={icon} />, badge: String(certs.length) }],
    },
    {
      title: t("app.navSources"),
      items: [
        {
          id: "public_acme",
          label: t("common.publicSslDns"),
          icon: <Globe className={icon} />,
          badge: sysSettings && !sysSettings.public_acme_enabled ? off : undefined,
        },
        {
          id: "pki",
          label: t("common.internalCa"),
          icon: <Award className={icon} />,
          badge: sysSettings && !sysSettings.internal_pki_enabled ? off : String(cas.length),
        },
      ],
    },
    {
      title: t("app.navClientAccess"),
      items: [
        { id: "client_access", label: t("app.clientAccessNav"), icon: <PlugZap className={icon} /> },
        {
          id: "ad_enroll",
          label: t("common.windowsAdGpo"),
          icon: <Laptop className={icon} />,
          badge: sysSettings && !sysSettings.win_ca_enabled ? off : undefined,
        },
      ],
    },
    {
      title: t("app.navDistribution"),
      items: [{ id: "targets", label: t("common.rolloutAgents"), icon: <ServerCog className={icon} /> }],
    },
    {
      title: t("app.navMonitoring"),
      items: [
        { id: "monitoring", label: t("monitoring.monitoringAlerting"), icon: <Activity className={icon} /> },
        {
          id: "firewall",
          label: t("common.firewallMatrix"),
          icon: <Network className={icon} />,
          badge: fwHint ? t("app.review") : undefined,
          alert: Boolean(fwHint),
        },
      ],
    },
    {
      title: t("app.navAdministration"),
      items: [
        { id: "tenants", label: t("app.tenants"), icon: <Building2 className={icon} />, badge: String(tenants.length) },
        ...(can("manage_users") ? [{ id: "users" as const, label: t("app.usersRbac"), icon: <Users className={icon} /> }] : []),
        ...(isSuperAdmin ? [{ id: "sso" as const, label: t("app.ssoNav"), icon: <KeyRound className={icon} /> }] : []),
        ...(isSuperAdmin ? [{ id: "modules" as const, label: t("app.modulesNav"), icon: <Puzzle className={icon} /> }] : []),
        { id: "system", label: t("app.systemAudit"), icon: <Database className={icon} /> },
        {
          id: "account",
          label: t("app.accountMfa"),
          icon: <UserCheck className={icon} />,
          badge: me?.totp_enabled ? "MFA" : undefined,
        },
      ],
    },
  ];
  return groups;
}
