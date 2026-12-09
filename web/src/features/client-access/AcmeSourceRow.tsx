import { useState, type FormEvent } from "react";
import { CopyButton } from "../../components/CopyButton";
import { apiRequest, type ACMEAccountItem, type ACMEOpenAccess } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { useCan } from "../../lib/permissions";

const input =
  "w-full min-w-0 px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-sm font-mono";
const split = (s: string) =>
  s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);

interface Props {
  name: string;
  url: string;
  /** PUT-Ziel, z. B. /api/v1/pki/cas/{id}/acme-access */
  saveUrl: string;
  open?: ACMEOpenAccess | null;
  /** nur beim Public-Proxy: Kontowahl */
  accounts?: ACMEAccountItem[];
  accountId?: string;
  onSaved: () => void;
}

/** Eine ACME-Quelle (Sub-CA oder Public-Proxy): Verzeichnis-URL, „EAB verlangen“ bzw. Domains + Netze, Proxy-Konto. */
export function AcmeSourceRow({ name, url, saveUrl, open, accounts, accountId, onSaved }: Props) {
  const { t } = useI18n();
  const can = useCan();
  const { pushToast, busy, setBusy } = useApp();
  const [requireEab, setRequireEab] = useState(!open);
  const [domains, setDomains] = useState(open?.allowed_domains.join(", ") ?? "");
  const [cidrs, setCidrs] = useState(open?.allowed_cidrs.join(", ") ?? "");
  const [account, setAccount] = useState(accountId ?? "");
  const editable = can("manage_pki");

  async function save(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await apiRequest(saveUrl, {
        method: "PUT",
        body: {
          open_access: requireEab ? null : { allowed_domains: split(domains), allowed_cidrs: split(cidrs) },
          acme_account_id: account,
        },
      });
      pushToast("ok", t("app.acmeAccessSaved", { name }));
      onSaved();
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <li className="py-3 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold min-w-0 break-words">{name}</span>
        <span className="flex items-center gap-2 min-w-0">
          <code className="text-xs text-sky-600 dark:text-sky-400 break-all">{url}</code>
          <CopyButton text={url} />
        </span>
      </div>
      {editable && (
        <form onSubmit={save} className="space-y-2 text-sm">
          <label className="flex items-start gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={requireEab}
              onChange={(e) => setRequireEab(e.target.checked)}
              className="mt-0.5"
            />
            <span className="min-w-0">
              {t("app.requireEab")}
              <span className="block text-xs text-slate-500 dark:text-slate-400">
                {requireEab ? t("app.requireEabOn") : t("app.requireEabOff")}
              </span>
            </span>
          </label>
          {!requireEab && (
            <div className="grid sm:grid-cols-2 gap-2">
              <input
                aria-label={t("app.openDomains")}
                placeholder={t("app.openDomains")}
                value={domains}
                onChange={(e) => setDomains(e.target.value)}
                required
                className={input}
              />
              <input
                aria-label={t("app.openCidrs")}
                placeholder={t("app.openCidrs")}
                value={cidrs}
                onChange={(e) => setCidrs(e.target.value)}
                required
                className={input}
              />
            </div>
          )}
          {!requireEab && <p className="text-xs text-slate-500 dark:text-slate-400">{t("common.domainPatternHelp")}</p>}
          {accounts && (
            <select
              aria-label={t("app.proxyAccount")}
              value={account}
              onChange={(e) => setAccount(e.target.value)}
              className={input}
            >
              <option value="">{t("app.proxyAccountAuto")}</option>
              {accounts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          )}
          <button
            type="submit"
            disabled={busy}
            className="px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-40 text-white text-xs font-semibold cursor-pointer"
          >
            {t("app.saveAccess")}
          </button>
        </form>
      )}
    </li>
  );
}
