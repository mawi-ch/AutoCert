import { useSubTab } from "../../app/useSubTab";
import { Globe, KeyRound, ShieldCheck } from "lucide-react";
import { SubTabBar } from "../../components/SubTabBar";
import { useI18n } from "../../i18n";
import { Props, usePublicAcmeState } from "./usePublicAcmeState";
import { DnsProvidersTab } from "./tabs/DnsProvidersTab";
import { AcmeAccountsTab } from "./tabs/AcmeAccountsTab";
import { OrderCertificateTab } from "./tabs/OrderCertificateTab";
import { PublicAcmeContext } from "./PublicAcmeContext";

export default function PublicAcmeView(props: Props) {
  const { t } = useI18n();
  const state = usePublicAcmeState(props);
  const { providers, accounts } = state;
  const [subTab, setSubTab] = useSubTab(["dns", "accounts", "order"] as const);

  return (
    <PublicAcmeContext.Provider value={state}>
      <div className="space-y-6">
        {/* Header & Sub-Navigation */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
              <Globe className="w-6 h-6 text-sky-400" /> {t("publicAcme.publicCertificatesDns01")}
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">{t("publicAcme.n100OutboundOnlyInbound")}</p>
          </div>

          <SubTabBar
            activeId={subTab}
            onChange={setSubTab}
            tabs={[
              {
                id: "dns",
                label: `1. ${t("publicAcme.dns01ProvidersTemplates")}`,
                count: providers.length,
                icon: <Globe className="w-3.5 h-3.5" />,
              },
              {
                id: "accounts",
                label: `2. ${t("publicAcme.publicCasAccounts")}`,
                count: accounts.length,
                icon: <KeyRound className="w-3.5 h-3.5" />,
              },
              {
                id: "order",
                label: `3. ${t("publicAcme.orderWildcardFqdn")}`,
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
