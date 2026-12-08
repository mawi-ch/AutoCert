import { useEffect, useState } from "react";
import { Copy, PlugZap } from "lucide-react";
import { apiRequest, asArray, type DNSProviderItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { usePkiState } from "../pki/usePkiState";
import { PkiContext } from "../pki/PkiContext";
import { PkiEabTab } from "../pki/tabs/PkiEabTab";
import { useVaultState } from "../vault/useVaultState";
import { VaultContext } from "../vault/VaultContext";
import { VaultEabTab } from "../vault/tabs/VaultEabTab";

const card = "p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800";

/** Alles, womit sich Clients verbinden: interner ACME (EAB), alle EAB-Tokens und die Public-ACME-Proxy-URLs. */
export function ClientAccessView() {
  const { t } = useI18n();
  const { selectedTenantId, token, cas, certs, pushToast, loadTenantScopedData, navigate } = useApp();
  const pki = usePkiState();
  const vault = useVaultState({
    tenantId: selectedTenantId,
    cas,
    certs,
    onChanged: () => void loadTenantScopedData(selectedTenantId, token),
    pushToast,
  });
  const [providers, setProviders] = useState<DNSProviderItem[]>([]);
  useEffect(() => {
    if (!selectedTenantId) return;
    apiRequest<DNSProviderItem[]>("/api/v1/dns-providers")
      .then((list) => setProviders(asArray(list)))
      .catch(() => setProviders([]));
  }, [selectedTenantId]);

  return (
    <PkiContext.Provider value={pki}>
      <VaultContext.Provider value={vault}>
        <div className="space-y-6">
          <div>
            <h2 className="text-2xl font-bold tracking-tight flex items-center gap-2.5">
              <PlugZap className="w-6 h-6 text-sky-500" aria-hidden="true" /> {t("app.clientAccessTitle")}
            </h2>
            <p className="text-sm text-slate-500 dark:text-slate-400">{t("app.clientAccessHint")}</p>
          </div>

          <PkiEabTab onCreated={vault.loadExtras} />
          <VaultEabTab />

          <section className={card} aria-labelledby="proxy-title">
            <h3 id="proxy-title" className="text-base font-bold">
              {t("app.publicProxyTitle")}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 mb-3">{t("app.publicProxyHint")}</p>
            {providers.length === 0 ? (
              <button
                type="button"
                onClick={() => navigate("public_acme", "dns")}
                className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
              >
                {t("app.publicProxyEmpty")}
              </button>
            ) : (
              <ul className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {providers.map((p) => {
                  const url = `https://${window.location.hostname}:8444/acme/public/${p.id}/directory`;
                  return (
                    <li key={p.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold min-w-0 break-words">{p.name}</span>
                      <span className="flex items-center gap-2 min-w-0">
                        <code className="text-xs text-sky-600 dark:text-sky-400 break-all">{url}</code>
                        <button
                          type="button"
                          aria-label={t("app.copyClipboard")}
                          onClick={() => {
                            navigator.clipboard.writeText(url);
                            pushToast("ok", t("publicAcme.publicAcmeProxyUrl"));
                          }}
                          className="shrink-0 p-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-sky-600 hover:text-white cursor-pointer"
                        >
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </span>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>
      </VaultContext.Provider>
    </PkiContext.Provider>
  );
}
