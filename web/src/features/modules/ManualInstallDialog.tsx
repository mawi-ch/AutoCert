import React, { useEffect, useRef, useState } from "react";
import { Github, Upload, X } from "lucide-react";
import { apiRequest } from "../../api";
import { useI18n } from "../../i18n";
import { Field } from "../../components/Field";
import { plainInputProps } from "../../lib/noAutofill";
import { useModulesCtx } from "./ModulesContext";
import { btn, input } from "./labels";
import type { ModuleItem } from "./types";

/** Modal dialog: install an own module from a ZIP file or a GitHub release. */
export function ManualInstallDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { t } = useI18n();
  const { busy, run, setSelectedId } = useModulesCtx();
  const ref = useRef<HTMLDialogElement>(null);
  const [repo, setRepo] = useState("");
  const [tag, setTag] = useState("");

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  async function install(fn: () => Promise<ModuleItem>, name: string) {
    let id = "";
    const ok = await run(async () => {
      id = (await fn()).id;
    }, t("system.modInstalled", { name }));
    if (ok) {
      setSelectedId(id);
      onClose();
    }
  }

  async function upload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    let bin = "";
    for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000));
    await install(
      () => apiRequest<ModuleItem>("/api/v1/modules/upload", { method: "POST", body: { zip_base64: btoa(bin) } }),
      file.name,
    );
  }

  async function importGitHub(e: React.FormEvent) {
    e.preventDefault();
    await install(
      () => apiRequest<ModuleItem>("/api/v1/modules/import", { method: "POST", body: { repo, tag } }),
      `${repo}@${tag}`,
    );
  }

  return (
    <dialog
      ref={ref}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === ref.current) onClose();
      }}
      aria-labelledby="mod-manual-title"
      className="m-auto w-[min(40rem,calc(100vw-2rem))] max-h-[calc(100vh-2rem)] overflow-y-auto rounded-2xl p-0 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 border border-slate-200 dark:border-slate-800 shadow-2xl backdrop:bg-slate-950/60 backdrop:backdrop-blur-sm"
    >
      <div className="p-5 space-y-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 id="mod-manual-title" className="text-lg font-semibold">
              {t("system.modManualInstall")}
            </h3>
            <p className="text-xs text-slate-600 dark:text-slate-300 break-words">{t("system.modManualInstallHint")}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("system.modDialogClose")}
            className="shrink-0 p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="space-y-2">
          <h4 className="text-sm font-semibold flex items-center gap-2">
            <Upload className="w-4 h-4" aria-hidden="true" /> {t("system.modUpload")}
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-300">{t("system.modUploadHint")}</p>
          <label
            className={`${btn} bg-sky-600 hover:bg-sky-500 text-white w-fit focus-within:ring-2 focus-within:ring-sky-400`}
          >
            <Upload className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.modChooseZip")}
            <input type="file" accept=".zip,application/zip" onChange={upload} disabled={busy} className="sr-only" />
          </label>
        </div>

        <form onSubmit={importGitHub} autoComplete="off" className="space-y-2">
          <h4 className="text-sm font-semibold flex items-center gap-2">
            <Github className="w-4 h-4" aria-hidden="true" /> {t("system.modGitHub")}
          </h4>
          <p className="text-xs text-slate-600 dark:text-slate-300">{t("system.modGitHubHint")}</p>
          <div className="grid grid-cols-1 sm:grid-cols-[2fr_1fr_auto] gap-2 items-end">
            <Field label={t("system.modRepo")}>
              <input
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
                required
                placeholder="owner/autocert-module-x"
                {...plainInputProps}
                className={`${input} font-mono`}
              />
            </Field>
            <Field label={t("system.modTag")}>
              <input
                value={tag}
                onChange={(e) => setTag(e.target.value)}
                required
                placeholder="v1.0.0"
                {...plainInputProps}
                className={`${input} font-mono`}
              />
            </Field>
            <button type="submit" disabled={busy} className={`${btn} bg-sky-600 hover:bg-sky-500 text-white h-[38px]`}>
              {t("system.modImport")}
            </button>
          </div>
        </form>
      </div>
    </dialog>
  );
}
