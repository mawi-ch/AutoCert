import { type ReactNode, Suspense, lazy } from "react";
import { useI18n } from "../i18n";
import { useApp } from "./AppContext";

const DashboardView = lazy(() => import("../features/dashboard/DashboardView").then((m) => ({ default: m.DashboardView })));
const TenantsView = lazy(() => import("../features/tenants/TenantsView").then((m) => ({ default: m.TenantsView })));
const PkiView = lazy(() => import("../features/pki/PkiView").then((m) => ({ default: m.PkiView })));
const AccountView = lazy(() => import("../features/account/AccountView").then((m) => ({ default: m.AccountView })));
const SystemView = lazy(() => import("../features/system/SystemView").then((m) => ({ default: m.SystemView })));
const PublicAcmeView = lazy(() => import("../features/public-acme/PublicAcmeView"));
const VaultAndCrlView = lazy(() => import("../features/vault/VaultAndCrlView"));
const TargetsAndAgentsView = lazy(() => import("../features/targets/TargetsAndAgentsView").then((m) => ({ default: m.TargetsAndAgentsView })));
const MonitoringAndSsoView = lazy(() => import("../features/monitoring/MonitoringAndSsoView").then((m) => ({ default: m.MonitoringAndSsoView })));
const UsersPage = lazy(() => import("../features/users/UsersPage").then((m) => ({ default: m.UsersPage })));
const ClientAccessPage = lazy(() => import("../features/client-access/ClientAccessPage").then((m) => ({ default: m.ClientAccessPage })));
const WizardView = lazy(() => import("../features/wizard/WizardView").then((m) => ({ default: m.WizardView })));
const ModulesView = lazy(() => import("../features/modules/ModulesView").then((m) => ({ default: m.ModulesView })));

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

  let view: ReactNode = null;
  switch (activeTab) {
    case "dashboard":
      view = <DashboardView />;
      break;
    case "wizard":
      view = <WizardView />;
      break;
    case "tenants":
      view = <TenantsView />;
      break;
    case "pki":
      view = <PkiView />;
      break;
    case "account":
      view = <AccountView />;
      break;
    case "system":
      view = <SystemView />;
      break;
    case "public_acme":
      view = (
        <PublicAcmeView
          tenantId={selectedTenantId}
          onChanged={() => {
            notifyFirewallChange(t("app.publicAcmeDns01"));
            return loadTenantScopedData(selectedTenantId, token);
          }}
          pushToast={pushToast}
        />
      );
      break;
    case "vault":
      view = (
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
      break;
    case "targets":
      view = (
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
      break;
    case "client_access":
      view = <ClientAccessPage />;
      break;
    case "modules":
      view = isSuperAdmin ? <ModulesView /> : null;
      break;
    case "monitoring":
      view = (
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
      break;
    case "users":
      view = <UsersPage />;
      break;
    default:
      view = null;
  }

  return (
    <Suspense fallback={<div className="p-6 text-xs text-slate-500">{t("common.loading")}</div>}>
      {view}
    </Suspense>
  );
}
