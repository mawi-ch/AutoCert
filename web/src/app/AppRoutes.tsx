import { useI18n } from "../i18n";
import { useApp } from "./AppContext";
import { DashboardView } from "../features/dashboard/DashboardView";
import { TenantsView } from "../features/tenants/TenantsView";
import { PkiView } from "../features/pki/PkiView";
import { AccountView } from "../features/account/AccountView";
import { SystemView } from "../features/system/SystemView";
import PublicAcmeView from "../features/public-acme/PublicAcmeView";
import VaultAndCrlView from "../features/vault/VaultAndCrlView";
import { TargetsAndAgentsView } from "../features/targets/TargetsAndAgentsView";
import { MonitoringAndSsoView } from "../features/monitoring/MonitoringAndSsoView";
import { UsersPage } from "../features/users/UsersPage";
import { ClientAccessPage } from "../features/client-access/ClientAccessPage";
import { WizardView } from "../features/wizard/WizardView";
import { ModulesView } from "../features/modules/ModulesView";

/** Picks the matching feature view based on the active tab. */
export function AppRoutes() {
  const { t } = useI18n();
  const {
    activeTab,
    me,
    tenants,
    selectedTenantId,
    cas,
    certs,
    targets,
    token,
    pushToast,
    notifyFirewallChange,
    loadTenantScopedData,
  } = useApp();
  if (!me) return null;
  const reload = async () => {
    await loadTenantScopedData(selectedTenantId, token);
  };
  const isSuperAdmin = me.global_role === "GlobalSuperAdmin";

  switch (activeTab) {
    case "dashboard":
      return <DashboardView />;
    case "wizard":
      return <WizardView />;
    case "tenants":
      return <TenantsView />;
    case "pki":
      return <PkiView />;
    case "account":
      return <AccountView />;
    case "system":
      return <SystemView />;
    case "public_acme":
      return (
        <PublicAcmeView
          tenantId={selectedTenantId}
          onChanged={() => {
            notifyFirewallChange(t("app.publicAcmeDns01"));
            return loadTenantScopedData(selectedTenantId, token);
          }}
          pushToast={pushToast}
        />
      );
    case "vault":
      return (
        <VaultAndCrlView
          tenantId={selectedTenantId}
          cas={cas}
          certs={certs}
          onChanged={() => {
            notifyFirewallChange(t("app.vaultCrlPublisher"));
            return loadTenantScopedData(selectedTenantId, token);
          }}
          pushToast={pushToast}
        />
      );
    case "targets":
      return (
        <TargetsAndAgentsView
          tenantId={selectedTenantId}
          certs={certs}
          cas={cas}
          targets={targets}
          onRefresh={reload}
          onFirewallChange={notifyFirewallChange}
          pushToast={pushToast}
        />
      );
    case "client_access":
      return <ClientAccessPage />;
    case "modules":
      return isSuperAdmin ? <ModulesView /> : null;
    case "monitoring":
      return (
        <MonitoringAndSsoView
          tenantId={selectedTenantId}
          isSuperAdmin={isSuperAdmin}
          tenants={tenants}
          certs={certs}
          onRefresh={reload}
          onFirewallChange={notifyFirewallChange}
          pushToast={pushToast}
        />
      );
    case "users":
      return <UsersPage />;
    default:
      return null;
  }
}
