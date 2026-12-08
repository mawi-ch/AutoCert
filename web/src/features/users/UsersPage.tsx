import { KeyRound, Users } from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { SsoView } from "../monitoring/SsoView";
import { UsersAndRbacView } from "./UsersAndRbacView";

/** Benutzer und deren Anmeldung (lokal, AD, Entra ID) auf einer Seite. */
export function UsersPage() {
  const { t } = useI18n();
  const can = useCan();
  const { me, sys, tenants, selectedTenantId, certs, token, pushToast, notifyFirewallChange, loadTenantScopedData } =
    useApp();
  const isSuperAdmin = me?.global_role === "GlobalSuperAdmin";
  const [tab, setTab] = useSubTab(["users", "sso"] as const);
  const showUsers = can("manage_users");
  const active = !showUsers && isSuperAdmin ? "sso" : tab;
  if (!me) return null;
  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
            <Users className="w-6 h-6 text-sky-500" aria-hidden="true" /> {t("app.usersRbac")}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">{t("users.pageHint")}</p>
        </div>
        <SubTabBar
          activeId={active}
          onChange={setTab}
          tabs={[
            { id: "users", label: t("users.tabUsers"), icon: <Users className="w-3.5 h-3.5" />, hidden: !showUsers },
            { id: "sso", label: t("app.ssoNav"), icon: <KeyRound className="w-3.5 h-3.5" />, hidden: !isSuperAdmin },
          ]}
        />
      </div>
      {active === "users" && showUsers && (
        <UsersAndRbacView
          isSuperAdmin={Boolean(sys?.is_superadmin)}
          currentUserId={me.id}
          tenants={tenants}
          pushToast={pushToast}
        />
      )}
      {active === "sso" && isSuperAdmin && (
        <SsoView
          tenantId={selectedTenantId}
          isSuperAdmin={isSuperAdmin}
          tenants={tenants}
          certs={certs}
          onRefresh={() => loadTenantScopedData(selectedTenantId, token)}
          onFirewallChange={notifyFirewallChange}
          pushToast={pushToast}
        />
      )}
    </div>
  );
}
