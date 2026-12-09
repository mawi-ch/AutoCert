import { Laptop, PlugZap } from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { AdEnrollmentView } from "../ad-enrollment/AdEnrollmentView";
import { ClientAccessView } from "./ClientAccessView";

/** How clients request certificates themselves: ACME (with EAB) or Windows auto-enrollment via GPO. */
export function ClientAccessPage() {
  const { t } = useI18n();
  const { me, selectedTenantId, cas, notifyFirewallChange, pushToast, sysSettings } = useApp();
  const [tab, setTab] = useSubTab(["acme", "ad"] as const);
  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div>
          <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
            <PlugZap className="w-6 h-6 text-sky-500" aria-hidden="true" /> {t("app.navClientAccess")}
          </h2>
          <p className="text-sm text-slate-500 dark:text-slate-400">{t("app.clientAccessPageHint")}</p>
        </div>
        <SubTabBar
          activeId={tab}
          onChange={setTab}
          tabs={[
            { id: "acme", label: t("app.clientAccessNav"), icon: <PlugZap className="w-3.5 h-3.5" /> },
            {
              id: "ad",
              label:
                t("common.windowsAdGpo") + (sysSettings && !sysSettings.win_ca_enabled ? ` (${t("app.off")})` : ""),
              icon: <Laptop className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>
      {tab === "acme" && <ClientAccessView />}
      {tab === "ad" && (
        <AdEnrollmentView
          tenantId={selectedTenantId}
          isSuperAdmin={me?.global_role === "GlobalSuperAdmin"}
          cas={cas}
          onFirewallChange={notifyFirewallChange}
          pushToast={pushToast}
        />
      )}
    </div>
  );
}
