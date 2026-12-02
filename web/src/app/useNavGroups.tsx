import type { ReactNode } from "react";
import {
  Activity,
  Award,
  Database,
  FileKey2,
  Globe,
  LayoutDashboard,
  Laptop,
  Network,
  ServerCog,
  UserCheck,
  Users,
  Building2,
} from "lucide-react";
import { useI18n } from "../i18n";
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

/** Navigationsstruktur der Seitenleiste; Badges spiegeln Modulstatus und Mengen wider. */
export function useNavGroups(): NavGroup[] {
  const { t } = useI18n();
  const { me, sysSettings, cas, certs, tenants, fwHint } = useApp();
  const icon = "w-4 h-4";
  return [
    {
      title: t("app.overview"),
      items: [{ id: "dashboard", label: t("app.dashboardStatus"), icon: <LayoutDashboard className={icon} /> }],
    },
    {
      title: t("app.certificatesPki"),
      items: [
        {
          id: "public_acme",
          label: t("common.publicSslDns"),
          icon: <Globe className={icon} />,
          badge: sysSettings && !sysSettings.public_acme_enabled ? t("app.off") : "DNS-01",
        },
        {
          id: "pki",
          label: t("common.internalCa"),
          icon: <Award className={icon} />,
          badge: sysSettings && !sysSettings.internal_pki_enabled ? t("app.off") : String(cas.length),
        },
        {
          id: "ad_enroll",
          label: t("common.windowsAdGpo"),
          icon: <Laptop className={icon} />,
          badge: sysSettings && !sysSettings.win_ca_enabled ? t("app.off") : sysSettings?.win_ca_listen_addr || ":8445",
        },
        { id: "vault", label: t("app.vaultPfxCrl"), icon: <FileKey2 className={icon} />, badge: String(certs.length) },
      ],
    },
    {
      title: t("app.infrastructureNet"),
      items: [
        { id: "targets", label: t("common.rolloutAgents"), icon: <ServerCog className={icon} /> },
        { id: "monitoring", label: t("common.monitoringSso"), icon: <Activity className={icon} /> },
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
      title: "System",
      items: [
        { id: "tenants", label: t("app.tenants"), icon: <Building2 className={icon} />, badge: String(tenants.length) },
        { id: "users", label: t("app.usersRbac"), icon: <Users className={icon} /> },
        {
          id: "account",
          label: t("app.accountMfa"),
          icon: <UserCheck className={icon} />,
          badge: me?.totp_enabled ? "MFA" : undefined,
        },
        { id: "system", label: t("app.systemAudit"), icon: <Database className={icon} /> },
      ],
    },
  ];
}
