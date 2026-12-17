import { useSubTab } from "../../app/useSubTab";
import { Globe, KeyRound, ShieldCheck } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { Props, usePublicAcmeState } from "./usePublicAcmeState";
import { DnsProvidersTab } from "./tabs/DnsProvidersTab";
import { AcmeAccountsTab } from "./tabs/AcmeAccountsTab";
import { OrderCertificateTab } from "./tabs/OrderCertificateTab";
import { PublicAcmeContext } from "./PublicAcmeContext";
import { PageHeader } from "../../components/ui/PageHeader";

export default function PublicAcmeView(props: Props) {
  const { t } = useI18n();
  const state = usePublicAcmeState(props);
  const { providers, accounts } = state;
  const [subTab, setSubTab] = useSubTab(["accounts", "dns", "order"] as const);

  return (
    <PublicAcmeContext.Provider value={state}>
      <div className="space-y-6">
        {/* Header & Sub-Navigation */}
        <div className="space-y-4">
          <PageHeader icon={<Globe />} title={t("common.publicSslDns")} description={t("publicAcme.n100OutboundOnlyInbound")} />

          <SubTabBar
            activeId={subTab}
            onChange={setSubTab}
            tabs={[
              {
                id: "accounts",
                label: t("publicAcme.publicCasAccounts"),
                count: accounts.length,
                icon: <KeyRound className="w-3.5 h-3.5" />,
              },
              {
                id: "dns",
                label: t("publicAcme.dns01ProvidersTemplates"),
                count: providers.length,
                icon: <Globe className="w-3.5 h-3.5" />,
              },
              {
                id: "order",
                label: t("publicAcme.orderWildcardFqdn"),
                icon: <ShieldCheck className="w-3.5 h-3.5" />,
              },
            ]}
          />
        </div>

        {/* ==================== SUB-TAB 1: DNS-01 TEMPLATES & CNAME ==================== */}
        {subTab === "dns" && <DnsProvidersTab />}

        {/* ==================== SUB-TAB 2: PUBLIC ACME ACCOUNTS ==================== */}
        {subTab === "accounts" && <AcmeAccountsTab />}

        {/* ==================== SUB-TAB 3: ORDER PUBLIC CERT ==================== */}
        {subTab === "order" && <OrderCertificateTab />}
      </div>
    </PublicAcmeContext.Provider>
  );
}
