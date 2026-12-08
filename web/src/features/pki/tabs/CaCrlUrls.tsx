import { useState } from "react";
import { Pencil } from "lucide-react";
import { apiRequest, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useI18n } from "../../../i18n";
import { useCan } from "../../../lib/permissions";

/** CRL-Verteilpunkte einer CA: eigene URLs (gelten für neu ausgestellte Zertifikate) oder die Standard-URL. */
export function CaCrlUrls({ ca, crlBase }: { ca: CAItem; crlBase: string }) {
  const { t } = useI18n();
  const can = useCan();
  const { busy, setBusy, pushToast, loadTenantScopedData, selectedTenantId, token } = useApp();
  const custom = ca.custom_crl_urls ?? [];
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(custom.join("\n"));

  async function save() {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/pki/cas/${ca.id}/crl-urls`, {
        method: "PUT",
        body: { custom_crl_urls: text.split("\n").map((s) => s.trim()).filter(Boolean) },
      });
      pushToast("ok", t("pki.crlUrlsSaved", { slug: ca.slug }));
      setEditing(false);
      await loadTenantScopedData(selectedTenantId, token);
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (editing) {
    return (
      <div className="space-y-1.5 min-w-[16rem]">
        <textarea
          aria-label={t("pki.crlUrlsLabel", { slug: ca.slug })}
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={3}
          placeholder={`${crlBase}/crl/${ca.slug}.crl`}
          className="w-full px-2 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
        />
        <p className="font-sans text-[11px]">{t("pki.crlUrlsHint")}</p>
        <div className="flex gap-1.5">
          <button type="button" onClick={save} disabled={busy} className="px-2.5 py-1 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-[11px] font-semibold cursor-pointer">
            {t("pki.crlUrlsSave")}
          </button>
          <button type="button" onClick={() => setEditing(false)} className="px-2.5 py-1 rounded-lg bg-slate-200 dark:bg-slate-800 text-[11px] font-semibold cursor-pointer">
            {t("pki.crlUrlsCancel")}
          </button>
        </div>
      </div>
    );
  }
  return (
    <div className="flex items-start gap-1.5">
      <div className="min-w-0 break-all">
        {(custom.length ? custom : [`${crlBase}/crl/${ca.slug}.crl`]).map((u) => (
          <div key={u}>{u}</div>
        ))}
        <div>{`${crlBase}/ocsp/${ca.slug}`}</div>
      </div>
      {can("manage_pki") && ca.ca_type !== "root" && (
        <button
          type="button"
          aria-label={t("pki.crlUrlsLabel", { slug: ca.slug })}
          onClick={() => {
            setText(custom.join("\n"));
            setEditing(true);
          }}
          className="shrink-0 p-1 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-800 cursor-pointer"
        >
          <Pencil className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
