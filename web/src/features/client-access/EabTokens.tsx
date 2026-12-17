import React, { useState } from "react";
import { Plus } from "lucide-react";
import { apiRequest, asArray, type ACMEAccountItem, type DNSProviderItem } from "../../api";
import { useApp } from "../../app/AppContext";
import { CopyButton } from "../../components/CopyButton";
import { useConfirm } from "../../components/ConfirmDialog";
import { Button } from "../../components/ui/Button";
import { FormPanel, ListPanel } from "../../components/ui/ListPanel";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";
import { usePkiCtx } from "../pki/PkiContext";
import { useVaultCtx } from "../vault/VaultContext";

const field = "w-full min-w-0 px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm";

/** EAB tokens (RFC 8555 §7.3.4) for internal ACME and the public ACME proxy: list first, new token in a side panel. */
export function EabTokens({ providers, accounts }: { providers: DNSProviderItem[]; accounts: ACMEAccountItem[] }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { busy, setBusy, selectedTenantId, token, pushToast, loadTenantScopedData, navigate } = useApp();
  const { eabSubCA, subCAs } = usePkiCtx();
  const { eabList, loadExtras } = useVaultCtx();
  const [showForm, setShowForm] = useState(false);
  // Target: "ca:<id>" (internal ACME) or "dp:<id>" (public ACME proxy); the default is the active sub-CA.
  const [target, setTarget] = useState("");
  const effectiveTarget = target || (eabSubCA ? `ca:${eabSubCA}` : "");
  const [accountId, setAccountId] = useState("");
  const [cidrs, setCidrs] = useState("");
  const [desc, setDesc] = useState("");
  const [domains, setDomains] = useState("");
  const [snippet, setSnippet] = useState("");
  const list = (s: string) =>
    s
      .split(",")
      .map((v) => v.trim())
      .filter(Boolean);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!effectiveTarget) return;
    setBusy(true);
    try {
      const out = await apiRequest<{ kid: string; hmac_key: string; directory_url: string; allowed_domains: string[] }>(
        "/api/v1/acme/eab",
        {
          method: "POST",
          body: {
            sub_ca_id: effectiveTarget.startsWith("ca:") ? effectiveTarget.slice(3) : "",
            dns_provider_id: effectiveTarget.startsWith("dp:") ? effectiveTarget.slice(3) : "",
            acme_account_id: effectiveTarget.startsWith("dp:") ? accountId : "",
            description: desc,
            allowed_domains: list(domains),
            allowed_cidrs: list(cidrs),
            allow_preauthorized: true,
          },
        },
      );
      const names = out.allowed_domains.length > 0 ? out.allowed_domains : ["app.example.com"];
      const flags = names.map((d) => `-d "${d}"`).join(" ");
      const challenge = names.some((d) => d.startsWith("*.")) ? "--manual --preferred-challenges dns" : "--standalone";
      setSnippet(
        `# ACME Directory URL:\n${out.directory_url}\n\n` +
          `# EAB Key ID:   ${out.kid}\n# EAB HMAC Key: ${out.hmac_key}\n\n` +
          `# Linux / Synology (certbot – if :8444 uses internal TLS CA, set REQUESTS_CA_BUNDLE=/etc/ssl/certs/autocert-root.crt):\n` +
          `REQUESTS_CA_BUNDLE=/etc/ssl/certs/autocert-root.crt certbot certonly ${challenge} --server "${out.directory_url}" \\\n  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" ${flags}\n\n` +
          `# Synology / Linux (acme.sh):\n` +
          `acme.sh --issue ${flags} --standalone --server "${out.directory_url}" \\\n  --eab-kid "${out.kid}" --eab-hmac-key "${out.hmac_key}" --ca-bundle /etc/ssl/certs/autocert-root.crt\n\n` +
          `# Windows (win-acme):\n` +
          `wacs.exe --baseuri "${out.directory_url}" --eab-key-identifier "${out.kid}" --eab-key "${out.hmac_key}" --target manual --host "${names[0]}"`,
      );
      setShowForm(false);
      setDesc("");
      setDomains("");
      setCidrs("");
      pushToast("ok", t("pki.acmeEabProvisionerToken"));
      await loadTenantScopedData(selectedTenantId, token);
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(id: string) {
    const description = eabList.find((e) => e.id === id)?.description ?? id;
    const decision = await confirm({
      title: t("vault.revokeEabToken"),
      message: t("vault.clientsUsingTokenLonger", { desc: description }),
      confirmLabel: t("vault.revoke"),
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      await apiRequest(`/api/v1/acme/eab/${id}`, { method: "DELETE" });
      pushToast("ok", t("vault.eabTokenRevoked"));
      await loadExtras();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const noSource = subCAs.length === 0 && providers.length === 0;
  return (
    <div className="space-y-6">
      {snippet && (
        <div role="status" className="p-4 rounded-xl border border-emerald-500/40 bg-emerald-500/10 text-xs space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold">{t("pki.eabCreatedOnce")}</span>
            <Button variant="ghost" size="sm" onClick={() => setSnippet("")}>
              {t("common.close")}
            </Button>
          </div>
          <div className="relative">
            <CopyButton text={snippet} className="absolute top-2 right-2" />
            <pre className="p-3 rounded-lg bg-inset border border-line font-mono overflow-x-auto">{snippet}</pre>
          </div>
        </div>
      )}
      <ListPanel
        title={t("pki.eabListTitle")}
        hint={t("pki.eabListHint")}
        count={eabList.length}
        table
        action={
          can("manage_pki") &&
          !noSource && (
            <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
              <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("pki.eabNew")}
            </Button>
          )
        }
        empty={
          eabList.length === 0 &&
          (noSource ? (
            <>
              <p>{t("pki.noActiveSubCaHint")}</p>
              <Button variant="primary" size="sm" onClick={() => navigate("pki", "sub")}>
                {t("pki.goToSetup")}
              </Button>
            </>
          ) : (
            <p>{t("vault.eabTokensCreatedYet")}</p>
          ))
        }
      >
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-ink-faint border-b border-line">
              <th className="py-2 pr-3">{t("vault.description")}</th>
              <th className="py-2 pr-3">KID</th>
              <th className="py-2 pr-3">{t("vault.allowedFqdns")}</th>
              <th className="py-2 pr-3">{t("common.status")}</th>
              <th className="py-2">
                <span className="sr-only">{t("common.action")}</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {eabList.map((e) => (
              <tr key={e.id}>
                <td className="py-3 pr-3 font-medium">{e.description}</td>
                <td className="py-3 pr-3 font-mono text-xs text-accent-ink">{e.kid}</td>
                <td className="py-3 pr-3 font-mono text-xs break-all">{asArray(e.allowed_domains).join(", ")}</td>
                <td className="py-3 pr-3">
                  <span
                    className={`px-2 py-0.5 text-xs font-semibold rounded-full ${
                      e.revoked
                        ? "bg-rose-100 text-rose-800 dark:bg-rose-500/20 dark:text-rose-300"
                        : "bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300"
                    }`}
                  >
                    {e.revoked ? t("vault.eabRevoked") : t("vault.eabActive")}
                  </span>
                </td>
                <td className="py-3 text-right">
                  {!e.revoked && can("manage_pki") && (
                    <Button size="sm" onClick={() => void handleRevoke(e.id)}>
                      {t("vault.revoke")}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ListPanel>

      {showForm && (
        <FormPanel
          title={t("pki.eabNew")}
          submitLabel={t("pki.generateEabToken")}
          busy={busy || !effectiveTarget}
          onSubmit={handleCreate}
          onClose={() => setShowForm(false)}
        >
          <label className="block space-y-1">
            <span className="text-xs font-medium">{t("pki.eabFor")}</span>
            <select
              value={effectiveTarget}
              onChange={(e) => {
                setTarget(e.target.value);
                if (!e.target.value.startsWith("dp:")) setAccountId("");
              }}
              required
              className={field}
            >
              <option value="">{t("pki.eabTarget")}</option>
              <optgroup label={t("pki.eabTargetInternal")}>
                {subCAs.map((s) => (
                  <option key={s.id} value={`ca:${s.id}`}>
                    {s.common_name} ({s.slug})
                  </option>
                ))}
              </optgroup>
              {providers.length > 0 && (
                <optgroup label={t("pki.eabTargetProxy")}>
                  {providers.map((p) => (
                    <option key={p.id} value={`dp:${p.id}`}>
                      {p.name}
                    </option>
                  ))}
                </optgroup>
              )}
            </select>
          </label>
          {effectiveTarget.startsWith("dp:") && accounts.length > 0 && (
            <label className="block space-y-1">
              <span className="text-xs font-medium">{t("pki.eabAccountOverride")}</span>
              <select value={accountId} onChange={(e) => setAccountId(e.target.value)} className={field}>
                <option value="">{t("pki.eabAccountProviderDefault")}</option>
                {accounts.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.email})
                  </option>
                ))}
              </select>
              <span className="block text-xs text-ink-muted">{t("pki.eabAccountOverrideHelp")}</span>
            </label>
          )}
          <label className="block space-y-1">
            <span className="text-xs font-medium">{t("vault.description")}</span>
            <input
              placeholder={t("pki.descriptionEGSynology")}
              value={desc}
              onChange={(e) => setDesc(e.target.value)}
              required
              className={field}
            />
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium">{t("vault.allowedFqdns")}</span>
            <input
              placeholder={t("pki.allowedFqdnsWildcardsE")}
              value={domains}
              onChange={(e) => setDomains(e.target.value)}
              required
              className={`${field} font-mono`}
            />
            <span className="block text-xs text-ink-muted">{t("common.domainPatternHelp")}</span>
          </label>
          <label className="block space-y-1">
            <span className="text-xs font-medium">{t("pki.eabCidrsOptional")}</span>
            <input
              value={cidrs}
              onChange={(e) => setCidrs(e.target.value)}
              className={`${field} font-mono`}
            />
          </label>
        </FormPanel>
      )}
    </div>
  );
}
