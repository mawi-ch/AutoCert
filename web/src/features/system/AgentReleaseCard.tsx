import React, { useEffect, useState } from "react";
import { CloudDownload, Upload } from "lucide-react";
import { apiRequest, uploadFiles, type AgentReleaseStatus } from "../../api";
import { useApp } from "../../app/AppContext";
import { useI18n } from "../../i18n";
import { Button, buttonClass } from "../../components/ui/Button";
import { Section } from "../../components/ui/Section";

/** Signed agent programs of the server version, the source of automatic agent updates (superadmin only). */
export function AgentReleaseCard() {
  const { t } = useI18n();
  const { busy, setBusy, pushToast } = useApp();
  const [status, setStatus] = useState<AgentReleaseStatus | null>(null);

  useEffect(() => {
    apiRequest<AgentReleaseStatus>("/api/v1/system/agent-release")
      .then(setStatus)
      .catch((err) => pushToast("err", (err as Error).message));
  }, [pushToast]);

  async function run(action: () => Promise<AgentReleaseStatus>) {
    setBusy(true);
    try {
      const next = await action();
      setStatus(next);
      pushToast("ok", t("system.agentReleaseStored", { version: next.version }));
    } catch (err) {
      pushToast("err", (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function importFiles(e: React.ChangeEvent<HTMLInputElement>) {
    const files = Array.from(e.target.files ?? []);
    e.target.value = "";
    if (files.length > 0) {
      void run(() => uploadFiles<AgentReleaseStatus>("/api/v1/system/agent-release/import", "files", files));
    }
  }

  return (
    <Section
      title={
        <>
          <CloudDownload className="w-4 h-4 text-accent-ink" aria-hidden="true" /> {t("system.agentReleaseTitle")}
        </>
      }
      hint={t("system.agentReleaseHint")}
    >
      {status && (
        <div className="space-y-3">
          {!status.key_configured ? (
            <p role="note" className="p-2.5 rounded-lg bg-warn/15 border border-warn/50 text-xs text-warn-ink break-words">
              {t("system.agentReleaseNoKey")}
            </p>
          ) : (
            <p className={`text-sm break-words ${status.ready ? "text-ok-ink" : "text-warn-ink"}`}>
              {status.ready
                ? t("system.agentReleaseReady", {
                    version: status.version,
                    platforms: (status.os_arch ?? []).join(", "),
                    source: status.source === "import" ? t("system.agentReleaseSourceImport") : t("system.agentReleaseSourceGithub"),
                  })
                : t("system.agentReleaseMissing", { version: status.version })}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="secondary"
              size="sm"
              disabled={busy || !status.key_configured}
              onClick={() => run(() => apiRequest<AgentReleaseStatus>("/api/v1/system/agent-release/fetch", { method: "POST" }))}
            >
              <CloudDownload className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.agentReleaseFetch")}
            </Button>
            <label
              className={`${buttonClass("secondary", "sm")} ${busy || !status.key_configured ? "opacity-50 pointer-events-none" : "cursor-pointer"} focus-within:ring-2 focus-within:ring-accent`}
            >
              <Upload className="w-3.5 h-3.5" aria-hidden="true" /> {t("system.agentReleaseImport")}
              <input
                type="file"
                multiple
                onChange={importFiles}
                disabled={busy || !status.key_configured}
                className="sr-only"
              />
            </label>
          </div>
          <p className="text-[11px] text-ink-muted break-words">
            {t("system.agentReleaseImportHint", { version: status.version })}{" "}
            <a
              href={status.release_url}
              target="_blank"
              rel="noopener noreferrer"
              className="text-accent-ink underline decoration-sky-400/50 hover:decoration-current"
            >
              {t("system.agentReleaseImportLink", { version: status.version })}
            </a>
          </p>
        </div>
      )}
    </Section>
  );
}
