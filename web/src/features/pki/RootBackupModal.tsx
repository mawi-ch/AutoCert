import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { usePkiCtx } from "./PkiContext";

/** Notfall-Sicherungskarte direkt nach dem Anlegen einer Root-CA (Passphrase wird nur hier angezeigt). */
export function RootBackupModal() {
  const { t } = useI18n();
  const { pushToast } = useApp();
  const { rootBackupCard, setRootBackupCard, showRootPass, setShowRootPass } = usePkiCtx();
  return (
    <>
    {rootBackupCard && (
      <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
        <div className="w-full max-w-2xl rounded-2xl bg-white dark:bg-slate-900 border border-amber-500/50 shadow-2xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <h3 className="text-lg font-bold text-amber-600 dark:text-amber-400">
                {t("app.rootCaEmergencyBackup")}
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-300 mt-1">{t("app.storeTheseRootCa")}</p>
            </div>
            <button
              type="button"
              onClick={() => setRootBackupCard(null)}
              className="px-2.5 py-1 rounded-lg text-xs font-semibold bg-slate-200 dark:bg-slate-800 cursor-pointer"
            >
              ✕
            </button>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs bg-slate-50 dark:bg-slate-950 p-3.5 rounded-xl border border-slate-200 dark:border-slate-800">
            <div>
              <span className="text-slate-500">ID:</span> <code className="font-mono">{rootBackupCard.id}</code>
            </div>
            <div>
              <span className="text-slate-500">Slug:</span> <code className="font-mono">{rootBackupCard.slug}</code>
            </div>
            <div>
              <span className="text-slate-500">{t("app.commonName")}</span>{" "}
              <strong>{rootBackupCard.commonName}</strong>
            </div>
            <div>
              <span className="text-slate-500">{t("app.algorithm")}</span>{" "}
              <code className="font-mono">{rootBackupCard.keyAlg}</code>
            </div>
            <div className="sm:col-span-2 flex items-center justify-between gap-2 pt-1 border-t border-slate-200 dark:border-slate-800">
              <span>
                <span className="text-slate-500">{t("app.rootPassphrase")} </span>
                <code className="font-mono font-semibold">
                  {showRootPass ? rootBackupCard.passphrase : "••••••••••••••••"}
                </code>
              </span>
              <button
                type="button"
                onClick={() => setShowRootPass((v) => !v)}
                className="px-2 py-1 rounded-md bg-slate-200 dark:bg-slate-800 text-[11px] font-semibold cursor-pointer"
              >
                {showRootPass ? t("app.hide") : t("app.show")}
              </button>
            </div>
          </div>
          {rootBackupCard.certPem && (
            <div>
              <div className="text-xs font-semibold mb-1">{t("app.rootCertificatePem")}</div>
              <pre className="p-3 rounded-xl bg-slate-950 text-[11px] text-emerald-300 overflow-x-auto max-h-40">
                {rootBackupCard.certPem}
              </pre>
            </div>
          )}
          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => {
                const text = `AutoCert Root-CA Backup\nID: ${rootBackupCard.id}\nSlug: ${rootBackupCard.slug}\nCN: ${rootBackupCard.commonName}\nOrg: ${rootBackupCard.org}\nAlgorithm: ${rootBackupCard.keyAlg}\nPassphrase: ${rootBackupCard.passphrase}\n\n${rootBackupCard.certPem}`;
                navigator.clipboard.writeText(text);
                pushToast("ok", t("app.rootCaBackupData"));
              }}
              className="px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold cursor-pointer"
            >
              {t("app.copyClipboard")}
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="px-3.5 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold cursor-pointer"
            >
              {t("app.printPdf")}
            </button>
            <button
              type="button"
              onClick={() => setRootBackupCard(null)}
              className="px-3.5 py-2 rounded-xl bg-slate-200 dark:bg-slate-800 text-xs font-semibold cursor-pointer"
            >
              {t("app.understoodClose")}
            </button>
          </div>
        </div>
      </div>
    )}
    </>
  );
}
