import type { ReactNode } from "react";
import {
  Activity,
  Award,
  Database,
  FileKey2,
  Globe,
  LayoutDashboard,
  ListChecks,
  PlugZap,
  Puzzle,
  ServerCog,
  Users,
  Building2,
} from "lucide-react";
import { useI18n } from "../i18n";
import { useCan } from "../lib/permissions";
import { useApp } from "./AppContext";
import type { TabKey } from "./types";
import { useOnboarding } from "../features/wizard/useOnboarding";

export interface NavItem {
  id: TabKey;
  label: string;
  icon: ReactNode;
  badge?: string;
  alert?: boolean;
}

export interface NavGroup {
  /** Without a title the group is part of the daily work block at the top. */
  title?: string;
  /** Administration: folded away unless the active page or an alert is inside. */
  collapsible?: boolean;
  items: NavItem[];
}

/**
 * Navigation by daily work: today → certificates → systems → certificate authorities → devices → monitoring,
 * administration folded away at the end. Badges reflect module status and counts. Account & MFA is in the user menu.
 */
export function useNavGroups(): NavGroup[] {
  const { t } = useI18n();
  const can = useCan();
  const { me, sysSettings, cas, certs, tenants, fwHint } = useApp();
  const { tracks } = useOnboarding();
  const isSuperAdmin = me?.global_role === "GlobalSuperAdmin";
  const icon = "w-4 h-4";
  const off = t("app.off");
  // The setup stays in the menu until every step is done or skipped.
  const steps = tracks.flatMap((tr) => tr.steps);
  const setupLeft = steps.filter((st) => !st.done && !st.skipped).length;
  const groups: NavGroup[] = [
    {
      items: [
        { id: "dashboard", label: t("app.dashboardStatus"), icon: <LayoutDashboard className={icon} /> },
        ...(setupLeft > 0
          ? [
              {
                id: "wizard" as const,
                label: t("app.setupNav"),
                icon: <ListChecks className={icon} />,
                badge: `${steps.length - setupLeft}/${steps.length}`,
              },
            ]
          : []),
        { id: "vault", label: t("vault.certificatesTitle"), icon: <FileKey2 className={icon} />, badge: String(certs.length) },
        { id: "targets", label: t("common.rolloutAgents"), icon: <ServerCog className={icon} /> },
      ],
    },
    {
      title: t("app.navCas"),
      items: [
        {
          id: "public_acme",
          label: t("app.navCaPublic"),
          icon: <Globe className={icon} />,
          badge: sysSettings && !sysSettings.public_acme_enabled ? off : undefined,
        },
        {
          id: "pki",
          label: t("app.navCaInternal"),
          icon: <Award className={icon} />,
          badge: sysSettings && !sysSettings.internal_pki_enabled ? off : String(cas.length),
        },
      ],
    },
    {
      items: [
        { id: "client_access", label: t("app.navClientAccess"), icon: <PlugZap className={icon} /> },
        { id: "monitoring", label: t("monitoring.monitoringAlerting"), icon: <Activity className={icon} /> },
      ],
    },
    {
      title: t("app.navAdministration"),
      collapsible: true,
      items: [
        { id: "tenants", label: t("app.tenants"), icon: <Building2 className={icon} />, badge: String(tenants.length) },
        ...(can("manage_users") || isSuperAdmin
          ? [{ id: "users" as const, label: t("app.usersRbac"), icon: <Users className={icon} /> }]
          : []),
        ...(isSuperAdmin ? [{ id: "modules" as const, label: t("app.modulesNav"), icon: <Puzzle className={icon} /> }] : []),
        {
          id: "system",
          label: t("app.systemAudit"),
          icon: <Database className={icon} />,
          badge: fwHint ? t("app.review") : undefined,
          alert: Boolean(fwHint),
        },
      ],
    },
  ];
  return groups;
}
