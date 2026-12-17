import React, { useState } from "react";
import { Plus, Trash2 } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { usePublicAcmeCtx } from "../PublicAcmeContext";
import { secretInputProps } from "../../../lib/noAutofill";
import { Button } from "../../../components/ui/Button";
import { FormPanel, ListPanel, listRow } from "../../../components/ui/ListPanel";

export function AcmeAccountsTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { pushToast, busy, setBusy, accounts, loadAll } = usePublicAcmeCtx();
  // Public ACME Account Form
  const [showForm, setShowForm] = useState(false);
  const [accName, setAccName] = useState("Let's Encrypt Staging");
  const [accPreset, setAccPreset] = useState("letsencrypt_staging");
  const [accCustomURL, setAccCustomURL] = useState("");
  const [accEmail, setAccEmail] = useState("");
  const [accEabKID, setAccEabKID] = useState("");
  const [accEabHMAC, setAccEabHMAC] = useState("");
  const [accPreferredChain, setAccPreferredChain] = useState("");
  async function handleCreateAccount(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest("/api/v1/acme/accounts", {
        method: "POST",
        body: {
          name: accName,
          preset: accPreset,
          directory_url: accCustomURL,
          email: accEmail,
          eab_kid: accEabKID,
          eab_hmac_key: accEabHMAC,
          preferred_chain: accPreferredChain,
        },
      });
      setAccEmail("");
      setAccEabKID("");
      setAccEabHMAC("");
      setAccPreferredChain("");
      pushToast("ok", t("publicAcme.publicAcmeAccountCreated"));
      setShowForm(false);
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function handleDeleteAccount(id: string) {
    const name = accounts.find((x) => x.id === id)?.name ?? id;
    const decision = await confirm({
      title: t("publicAcme.deleteAcmeAccount"),
      message: t("publicAcme.removedAccountKeyLost", { name }),
      confirmLabel: t("common.delete"),
      requireText: name,
    });
    if (!decision.ok) return;
    setBusy(true);
    try {
      const out = await apiRequest<{ deactivated: boolean }>(`/api/v1/acme/accounts/${id}`, { method: "DELETE" });
      pushToast(out.deactivated ? "ok" : "err", t(out.deactivated ? "publicAcme.acmeAccountRemoved" : "publicAcme.acmeAccountRemovedNotDeactivated"));
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  const addButton = can("manage_pki") && (
    <Button variant="primary" size="sm" onClick={() => setShowForm(true)}>
      <Plus className="w-3.5 h-3.5" aria-hidden="true" /> {t("publicAcme.createPublicCaAccount")}
    </Button>
  );
  return (
    <>
      <ListPanel
        title={t("publicAcme.storedAcmeAccountsTitle")}
        count={accounts.length}
        action={accounts.length > 0 && addButton}
        empty={
          accounts.length === 0 && (
            <>
              <p>{t("publicAcme.publicCaAccountYet")}</p>
              {addButton}
            </>
          )
        }
      >
        {accounts.map((a) => (
          <li key={a.id} className={`${listRow} flex items-center justify-between gap-4`}>
            <div className="min-w-0">
              <div className="font-semibold text-sm break-words">{a.name}</div>
              <div className="text-xs font-mono text-ink-muted mt-0.5 [overflow-wrap:anywhere]">{a.directory_url}</div>
              <div className="text-xs text-ink-faint mt-1 break-words">
                {t("common.contact")} {a.email} {a.eab_kid ? `· EAB KID: ${a.eab_kid}` : ""}
                {a.preferred_chain ? ` · ${t("publicAcme.preferredChainShown", { name: a.preferred_chain })}` : ""}
              </div>
            </div>
            {can("manage_pki") && (
              <button
                type="button"
                onClick={() => handleDeleteAccount(a.id)}
                aria-label={t("common.delete")}
                className="p-2 rounded-lg text-ink-faint hover:text-rose-600 dark:hover:text-rose-300 hover:bg-rose-500/10 cursor-pointer"
              >
                <Trash2 className="w-4 h-4" aria-hidden="true" />
              </button>
            )}
          </li>
        ))}
      </ListPanel>
      {showForm && (
        <FormPanel
          title={t("publicAcme.createPublicCaAccount")}
          submitLabel={t("publicAcme.createCaAccount")}
          busy={busy}
          onSubmit={handleCreateAccount}
          onClose={() => setShowForm(false)}
        >
          <p className="text-sm text-ink-muted">{t("publicAcme.autocertAutomaticallyGeneratesDedicated")}</p>
      <div>
        <label className="block text-xs font-medium mb-1">
          {t("publicAcme.selectCaTemplate")}
        </label>
        <select
          value={accPreset}
          onChange={(e) => {
            const v = e.target.value;
            setAccPreset(v);
            if (v === "letsencrypt_staging")
              setAccName("Let's Encrypt Staging (Test)");
            if (v === "letsencrypt_prod")
              setAccName("Let's Encrypt Production");
            if (v === "zerossl") setAccName("ZeroSSL (90d DV)");
            if (v === "google_trust") setAccName("Google Trust Services");
            if (v === "custom")
              setAccName("SwissSign / Sectigo / DigiCert ACME");
          }}
          className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
        >
          <option value="letsencrypt_staging">
            {t("publicAcme.letSEncryptStaging")}
          </option>
          <option value="letsencrypt_prod">
            {t("publicAcme.letSEncryptProduction")}
          </option>
          <option value="zerossl">{t("publicAcme.zerosslEab")}</option>
          <option value="google_trust">
            {t("publicAcme.googleTrustServicesEab")}
          </option>
          <option value="custom">
            {t("publicAcme.customCommercialCaSwisssign")}
          </option>
        </select>
        <p className="mt-1 text-xs text-ink-muted">
          {accPreset === "letsencrypt_staging"
            ? t("publicAcme.helpStaging")
            : accPreset === "letsencrypt_prod"
              ? t("publicAcme.helpProduction")
              : t("publicAcme.helpEab")}
        </p>
      </div>
      <div>
        <label className="block text-xs font-medium mb-1">
          {t("common.name2")}
        </label>
        <input
          value={accName}
          onChange={(e) => setAccName(e.target.value)}
          required
          className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
        />
      </div>
      {accPreset === "custom" && (
        <div>
          <label className="block text-xs font-medium mb-1">
            {t("publicAcme.acmeDirectoryUrl")}
          </label>
          <input
            value={accCustomURL}
            onChange={(e) => setAccCustomURL(e.target.value)}
            required
            placeholder="https://acme.swisssign.com/directory"
            className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
          />
        </div>
      )}
      <div>
        <label className="block text-xs font-medium mb-1">
          {t("publicAcme.contactEMailCa")}
        </label>
        <input
          type="email"
          value={accEmail}
          onChange={(e) => setAccEmail(e.target.value)}
          required
          placeholder="pki@firma.ch"
          className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
        />
      </div>
      {(accPreset === "zerossl" ||
        accPreset === "google_trust" ||
        accPreset === "custom") && (
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="block text-xs font-medium mb-1">
              EAB Key ID (KID)
            </label>
            <input
              value={accEabKID}
              onChange={(e) => setAccEabKID(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">
              EAB HMAC Key
            </label>
            <input
              type="password"
              {...secretInputProps}
              value={accEabHMAC}
              onChange={(e) => setAccEabHMAC(e.target.value)}
              className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm font-mono"
            />
          </div>
        </div>
      )}
      <div>
        <label
          htmlFor="acc-preferred-chain"
          className="block text-xs font-medium mb-1"
        >
          {t("publicAcme.preferredChainLabel")}
        </label>
        <input
          id="acc-preferred-chain"
          value={accPreferredChain}
          onChange={(e) => setAccPreferredChain(e.target.value)}
          maxLength={128}
          className="w-full px-3 py-2 rounded-lg bg-inset border border-line-strong text-sm"
        />
        <p className="mt-1 text-xs text-ink-muted">
          {t("publicAcme.preferredChainHelp")}
        </p>
      </div>
        </FormPanel>
      )}
    </>
  );
}
