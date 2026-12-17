import { useCallback, useEffect, useState } from "react";
import { apiRequest, asArray, type ACMEAccountItem, type DNSProviderItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { usePkiState } from "../pki/usePkiState";
import { PkiContext } from "../pki/PkiContext";
import { useVaultState } from "../vault/useVaultState";
import { VaultContext } from "../vault/VaultContext";
import { EabTokens } from "./EabTokens";
import { AcmeSourceRow } from "./AcmeSourceRow";
import { EstProfilesCard } from "./EstProfilesCard";
import { acmeBaseUrl } from "../../lib/acmeUrl";
import { LocalhostHint } from "../wizard/LocalhostHint";
import { Button } from "../../components/ui/Button";
import { ListPanel } from "../../components/ui/ListPanel";

/** What clients connect to, one tab each: ACME sources (internal sub-CAs, public proxy per DNS provider), EAB tokens, EST profiles. */
// Without a tab (setup wizard) it shows ACME and EAB together.
export function ClientAccessView({ tab }: { tab?: "acme" | "eab" | "est" }) {
  const { t } = useI18n();
  const { selectedTenantId, token, cas, certs, pushToast, loadTenantScopedData, navigate, sys } = useApp();
  const pki = usePkiState();
  const vault = useVaultState({
    tenantId: selectedTenantId,
    cas,
    certs,
    onChanged: () => void loadTenantScopedData(selectedTenantId, token),
    pushToast,
  });
  const [providers, setProviders] = useState<DNSProviderItem[]>([]);
  const [accounts, setAccounts] = useState<ACMEAccountItem[]>([]);
  const loadProviders = useCallback(() => {
    if (!selectedTenantId) return;
    apiRequest<DNSProviderItem[]>("/api/v1/dns-providers")
      .then((list) => setProviders(asArray(list)))
      .catch(() => setProviders([]));
    apiRequest<ACMEAccountItem[]>("/api/v1/acme/accounts")
      .then((list) => setAccounts(asArray(list)))
      .catch(() => setAccounts([]));
  }, [selectedTenantId]);
  useEffect(loadProviders, [loadProviders]);

  const acmeBase = acmeBaseUrl(sys);
  return (
    <PkiContext.Provider value={pki}>
      <VaultContext.Provider value={vault}>
        <div className="space-y-6">
          {(!tab || tab === "acme") && (
            <div className="space-y-6">
              <p className="text-sm text-ink-muted">{t("app.clientAccessHint")}</p>
              <LocalhostHint />

              <ListPanel
                title={t("app.internalAcmeTitle")}
                hint={t("app.internalAcmeHint")}
                count={pki.subCAs.length}
                empty={
                  pki.subCAs.length === 0 && (
                    <Button variant="primary" size="sm" onClick={() => navigate("pki", "sub")}>
                      {t("pki.goToSetup")}
                    </Button>
                  )
                }
              >
                {pki.subCAs.map((ca) => (
                  <AcmeSourceRow
                    key={ca.id + JSON.stringify(ca.acme_open_access ?? null)}
                    name={`${ca.common_name} (${ca.slug})`}
                    url={`${acmeBase}/${ca.slug}/directory`}
                    saveUrl={`/api/v1/pki/cas/${ca.id}/acme-access`}
                    open={ca.acme_open_access}
                    onSaved={() => void loadTenantScopedData(selectedTenantId, token)}
                  />
                ))}
              </ListPanel>

              <ListPanel
                title={t("app.publicProxyTitle")}
                hint={t("app.publicProxyHint")}
                count={providers.length}
                empty={
                  providers.length === 0 && (
                    <Button variant="primary" size="sm" onClick={() => navigate("public_acme", "dns")}>
                      {t("app.publicProxyEmpty")}
                    </Button>
                  )
                }
              >
                {providers.map((p) => (
                  <AcmeSourceRow
                    key={p.id + JSON.stringify(p.acme_open_access ?? null) + (p.acme_account_id ?? "")}
                    name={p.name}
                    url={`${acmeBase}/public/${p.id}/directory`}
                    saveUrl={`/api/v1/dns-providers/${p.id}/acme-access`}
                    open={p.acme_open_access}
                    accounts={accounts}
                    accountId={p.acme_account_id}
                    onSaved={loadProviders}
                  />
                ))}
              </ListPanel>

              <div className="p-4 rounded-xl bg-accent-soft border border-accent-ink/30 text-xs space-y-1.5">
                <div className="font-bold text-accent-ink">{t("pki.internalAcmeVsPublic")}</div>
                <p className="text-ink">{t("pki.selectionGuessedDomainName")}</p>
                <ul className="list-disc pl-5 space-y-0.5 font-mono text-[11px] text-ink break-all">
                  <li>{t("pki.internalCertOwnIssuing")}</li>
                  <li>{t("pki.publicCertLetS")}</li>
                </ul>
              </div>
            </div>
          )}
          {(!tab || tab === "eab") && <EabTokens providers={providers} accounts={accounts} />}
          {tab === "est" && <EstProfilesCard />}
        </div>
      </VaultContext.Provider>
    </PkiContext.Provider>
  );
}
