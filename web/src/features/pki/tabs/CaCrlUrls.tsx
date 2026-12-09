import { useState } from "react";
import { Pencil } from "lucide-react";
import { apiRequest, type CAItem } from "../../../api";
import { useApp } from "../../../app/AppContext";
import { useI18n } from "../../../i18n";
import { useCan } from "../../../lib/permissions";
import { CopyButton } from "../../../components/CopyButton";

type Kind = "crl" | "ocsp" | "aia";
const KINDS: Kind[] = ["crl", "ocsp", "aia"];
const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

/** CDP-, OCSP- und AIA-URLs, die eine CA in die von ihr ausgestellten Zertifikate schreibt. Eigene URLs ersetzen je Feld den Standard. */
export function CaCrlUrls({ ca, crlBase }: { ca: CAItem; crlBase: string }) {
  const { t } = useI18n();
  const can = useCan();
  const { busy, setBusy, pushToast, loadTenantScopedData, selectedTenantId, token } = useApp();
  const base = crlBase.split(/[,;\n]/)[0].trim().replace(/\/+$/, "");
  const custom: Record<Kind, string[]> = { crl: ca.custom_crl_urls ?? [], ocsp: ca.custom_ocsp_urls ?? [], aia: ca.custom_aia_urls ?? [] };
  // Root: der eingebaute OCSP-Responder signiert nicht für die Root, daher kein Standard.
  const defaults: Record<Kind, string[]> = {
    crl: [`${base}/crl/${ca.slug}.crl`],
    ocsp: ca.ca_type === "root" ? [] : [`${base}/ocsp/${ca.slug}`],
    aia: [`${base}/ca/${ca.slug}.crt`],
  };
  const labels: Record<Kind, string> = { crl: t("pki.urlKindCrl"), ocsp: t("pki.urlKindOcsp"), aia: t("pki.urlKindAia") };
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState<Record<Kind, string>>({ crl: "", ocsp: "", aia: "" });

  async function save() {
    setBusy(true);
    try {
      await apiRequest(`/api/v1/pki/cas/${ca.id}/crl-urls`, {
        method: "PUT",
        body: { custom_crl_urls: lines(text.crl), custom_ocsp_urls: lines(text.ocsp), custom_aia_urls: lines(text.aia) },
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
        {KINDS.map((k) => (
          <label key={k} className="block">
            <span className="font-sans text-[11px] font-semibold">{labels[k]}</span>
            <textarea
              value={text[k]}
              onChange={(e) => setText({ ...text, [k]: e.target.value })}
              rows={2}
              placeholder={defaults[k].join("\n")}
              className="w-full px-2 py-1.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-800 text-xs font-mono"
            />
          </label>
        ))}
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
  const hasCustom = KINDS.some((k) => custom[k].length > 0);
  const list = (
    <div className="min-w-0 break-all space-y-0.5">
      {KINDS.map((k) =>
        (custom[k].length ? custom[k] : defaults[k]).map((u) => (
          <div key={k + u} className="flex items-start gap-1">
            <span className="min-w-0">
              <span className="font-sans font-semibold">{labels[k]}:</span> {u}
            </span>
            <CopyButton text={u} className="shrink-0" />
          </div>
        ))
      )}
    </div>
  );
  return (
    <div className="flex items-start gap-1.5">
      {/* Standard-URLs zugeklappt; nur Abweichungen sind auf einen Blick sichtbar. */}
      {hasCustom ? (
        <div className="min-w-0 space-y-1">
          <span className="inline-flex font-sans px-2 py-0.5 rounded-full text-[10px] font-semibold bg-amber-500/15 text-amber-700 dark:text-amber-300">
            {t("pki.crlUrlsCustom")}
          </span>
          {list}
        </div>
      ) : (
        <details className="min-w-0">
          <summary className="cursor-pointer font-sans text-[11px] font-semibold">{t("pki.crlUrlsDefault")}</summary>
          {list}
        </details>
      )}
      {can("manage_pki") && (
        <button
          type="button"
          aria-label={t("pki.crlUrlsLabel", { slug: ca.slug })}
          onClick={() => {
            setText({ crl: custom.crl.join("\n"), ocsp: custom.ocsp.join("\n"), aia: custom.aia.join("\n") });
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
