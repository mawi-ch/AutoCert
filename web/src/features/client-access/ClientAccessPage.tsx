import { KeyRound, Laptop, PlugZap, Router } from "lucide-react";
import { useApp } from "../../app/AppContext";
import { useSubTab } from "../../app/useSubTab";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { AdEnrollmentView } from "../ad-enrollment/AdEnrollmentView";
import { ClientAccessView } from "./ClientAccessView";
import { PageHeader } from "../../components/ui/PageHeader";

/** How clients request certificates themselves: ACME, EAB tokens for it, EST for devices, or Windows auto-enrollment via GPO. */
export function ClientAccessPage() {
  const { t } = useI18n();
  const { me, selectedTenantId, cas, notifyFirewallChange, pushToast, sysSettings } = useApp();
  const [tab, setTab] = useSubTab(["acme", "eab", "est", "ad"] as const);
  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <PageHeader icon={<PlugZap />} title={t("app.navClientAccess")} description={t("app.clientAccessPageHint")} />
        <SubTabBar
          activeId={tab}
          onChange={setTab}
          tabs={[
            { id: "acme", label: t("app.clientAccessNav"), icon: <PlugZap className="w-3.5 h-3.5" /> },
            { id: "eab", label: t("app.clientAccessEab"), icon: <KeyRound className="w-3.5 h-3.5" /> },
            { id: "est", label: t("app.clientAccessEst"), icon: <Router className="w-3.5 h-3.5" /> },
            {
              id: "ad",
              label:
                t("common.windowsAdGpo") + (sysSettings && !sysSettings.win_ca_enabled ? ` (${t("app.off")})` : ""),
              icon: <Laptop className="w-3.5 h-3.5" />,
            },
          ]}
        />
      </div>
      {tab !== "ad" && <ClientAccessView tab={tab} />}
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
