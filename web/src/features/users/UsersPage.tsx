import { KeyRound, Users } from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { SsoView } from "../monitoring/SsoView";
import { UsersAndRbacView } from "./UsersAndRbacView";
import { PageHeader } from "../../components/ui/PageHeader";

/** Users and their sign-in (local, AD, Entra ID) on one page. */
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
        <PageHeader icon={<Users />} title={t("app.usersRbac")} description={t("users.pageHint")} />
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
