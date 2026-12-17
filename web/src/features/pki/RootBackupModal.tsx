import { CopyButton } from "../../components/CopyButton";
import { useI18n } from "../../i18n";
import { usePkiCtx } from "./PkiContext";

/** Emergency backup card right after creating a root CA (the passphrase is only shown here). */
export function RootBackupModal() {
  const { t } = useI18n();
  const { rootBackupCard, setRootBackupCard, showRootPass, setShowRootPass } = usePkiCtx();
  return (
    <>
      {rootBackupCard && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl bg-surface border border-amber-500/50 shadow-2xl p-6 space-y-4">
            <div className="flex items-start justify-between gap-3">
              <div>
                <h3 className="text-lg font-bold text-amber-600 dark:text-amber-400">
                  {t("app.rootCaEmergencyBackup")}
                </h3>
                <p className="text-xs text-ink-muted mt-1">{t("app.storeTheseRootCa")}</p>
              </div>
              <button
                type="button"
                onClick={() => setRootBackupCard(null)}
                className="px-2.5 py-1 rounded-lg text-xs font-semibold bg-raised cursor-pointer"
              >
                ✕
              </button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs bg-inset p-3.5 rounded-xl border border-line">
              <div>
                <span className="text-ink-faint">ID:</span> <code className="font-mono">{rootBackupCard.id}</code>
              </div>
              <div>
                <span className="text-ink-faint">Slug:</span> <code className="font-mono">{rootBackupCard.slug}</code>
              </div>
              <div>
                <span className="text-ink-faint">{t("app.commonName")}</span>{" "}
                <strong>{rootBackupCard.commonName}</strong>
              </div>
              <div>
                <span className="text-ink-faint">{t("app.algorithm")}</span>{" "}
                <code className="font-mono">{rootBackupCard.keyAlg}</code>
              </div>
              <div className="sm:col-span-2 flex items-center justify-between gap-2 pt-1 border-t border-line">
                <span>
                  <span className="text-ink-faint">{t("app.rootPassphrase")} </span>
                  <code className="font-mono font-semibold">
                    {showRootPass ? rootBackupCard.passphrase : "••••••••••••••••"}
                  </code>
                </span>
                <button
                  type="button"
                  onClick={() => setShowRootPass((v) => !v)}
                  className="px-2 py-1 rounded-md bg-raised text-[11px] font-semibold cursor-pointer"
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
              <CopyButton
                text={`AutoCert Root-CA Backup\nID: ${rootBackupCard.id}\nSlug: ${rootBackupCard.slug}\nCN: ${rootBackupCard.commonName}\nOrg: ${rootBackupCard.org}\nAlgorithm: ${rootBackupCard.keyAlg}\nPassphrase: ${rootBackupCard.passphrase}\n\n${rootBackupCard.certPem}`}
                label={t("app.copyClipboard")}
                className="px-3.5 py-2 rounded-xl"
              />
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
                className="px-3.5 py-2 rounded-xl bg-raised text-xs font-semibold cursor-pointer"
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
