import React, { useState } from "react";
import { Trash2, KeyRound } from "lucide-react";
import { apiRequest } from "../../../api";
import { useI18n } from "../../../i18n";
import { useConfirm } from "../../../components/ConfirmDialog";
import { useCan } from "../../../lib/permissions";
import { usePublicAcmeCtx } from "../PublicAcmeContext";
import { secretInputProps } from "../../../lib/noAutofill";

export function AcmeAccountsTab() {
  const { t } = useI18n();
  const confirm = useConfirm();
  const can = useCan();
  const { pushToast, busy, setBusy, accounts, loadAll } = usePublicAcmeCtx();
  // Public ACME Account Form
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
      await apiRequest(`/api/v1/acme/accounts/${id}`, { method: "DELETE" });
      pushToast("ok", t("publicAcme.acmeAccountRemoved"));
      await loadAll();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
        <div className="lg:col-span-2 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-1 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-sky-400" />{" "}
            {t("publicAcme.createPublicCaAccount")}
          </h3>
          <p className="text-xs text-slate-400 mb-4">
            {t("publicAcme.autocertAutomaticallyGeneratesDedicated")}
          </p>
          <form onSubmit={handleCreateAccount} className="space-y-3.5">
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
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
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
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                  className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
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
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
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
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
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
                    className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono"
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
                className="w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm"
              />
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                {t("publicAcme.preferredChainHelp")}
              </p>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-sm font-semibold cursor-pointer"
            >
              {t("publicAcme.createCaAccount")}
            </button>
          </form>
        </div>

        <div className="lg:col-span-3 p-6 rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h3 className="text-base font-bold mb-3">
            {t("publicAcme.storedAcmeAccounts", { count: accounts.length })}
          </h3>
          {accounts.length === 0 ? (
            <p className="text-sm text-slate-400">
              {t("publicAcme.publicCaAccountYet")}
            </p>
          ) : (
            <div className="space-y-3">
              {accounts.map((a) => (
                <div
                  key={a.id}
                  className="p-4 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4"
                >
                  <div>
                    <div className="font-semibold text-sm">{a.name}</div>
                    <div className="text-xs font-mono text-sky-400 mt-0.5">
                      {a.directory_url}
                    </div>
                    <div className="text-xs text-slate-500 mt-1">
                      {t("common.contact")} {a.email}{" "}
                      {a.eab_kid ? `· EAB KID: ${a.eab_kid}` : ""}
                      {a.preferred_chain
                        ? ` · ${t("publicAcme.preferredChainShown", { name: a.preferred_chain })}`
                        : ""}
                    </div>
                  </div>
                  {can("manage_pki") && (
                    <button
                      onClick={() => handleDeleteAccount(a.id)}
                      className="p-2 rounded-lg hover:bg-rose-500/20 text-rose-400 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
