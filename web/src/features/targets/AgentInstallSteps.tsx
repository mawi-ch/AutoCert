import { Download } from "lucide-react";
import { type AgentItem, apiRequest, downloadAuthorizedFile } from "../../api";
import { useI18n } from "../../i18n";
import { CopyButton } from "../../components/CopyButton";
import { buttonClass } from "../../components/ui/Button";
import { triggerTextDownload } from "../../lib/download";

/** Answer of POST /api/v1/agents: the new agent plus everything to install it once. */
export interface AgentOnboarding {
  agent: AgentItem;
  enroll_url: string;
  windows_command: string;
  linux_command: string;
  windows_script: string;
  linux_script: string;
  docker_compose?: string;
  mtls_cert_pem?: string;
  mtls_key_pem?: string;
  mtls_chain_pem?: string;
}

export const registerAgent = (body: {
  name: string;
  hostname: string;
  os_arch: string;
  is_site_relay: boolean;
  issuing_ca_id: string;
}) => apiRequest<AgentOnboarding>("/api/v1/agents", { method: "POST", body });

/** Download, script and command to install a freshly registered agent. The key material is shown only now. */
export function AgentInstallSteps({ result, onError }: { result: AgentOnboarding; onError: (msg: string) => void }) {
  const { t } = useI18n();
  const onboardingResult = result;
  const downloadBinary = (file: string) =>
    downloadAuthorizedFile(`/api/v1/agents/releases/${file}`, file).catch((err) => onError((err as Error).message));
  const downloadTextFile = triggerTextDownload;
  const isWin =
    onboardingResult.agent.os_arch.startsWith("windows");
  const isArm = onboardingResult.agent.os_arch === "linux/arm64";
  const exe = isWin
    ? "autocert-agent-windows-amd64.exe"
    : isArm
      ? "autocert-agent-linux-arm64"
      : "autocert-agent-linux-amd64";
  const script = isWin ? "install-agent.ps1" : "install-agent.sh";
  const cmd = isWin
    ? onboardingResult.windows_command
    : onboardingResult.linux_command;
  const btn = buttonClass("secondary", "sm");
  const dockerCmd = `chmod +x ${exe} && chmod 600 docker-compose.yml && docker compose up -d`;
  return (
    <div className="p-4 rounded-xl bg-emerald-500/5 border border-emerald-500/30 space-y-3 text-xs">
      <p className="font-bold text-sm text-emerald-700 dark:text-emerald-300">
        {t("targets.installTitle", {
          name: onboardingResult.agent.name,
        })}
      </p>
      <ol className="list-decimal pl-5 space-y-3">
        <li className="space-y-1.5">
          <p>{t("targets.installStep1")}</p>
          <button
            type="button"
            onClick={() => downloadBinary(exe)}
            className={btn}
          >
            <Download
              className="w-3.5 h-3.5"
              aria-hidden="true"
            />{" "}
            {exe}
          </button>
        </li>
        <li className="space-y-1.5">
          <p>{t("targets.installStep2")}</p>
          <button
            type="button"
            onClick={() =>
              downloadTextFile(
                script,
                isWin
                  ? onboardingResult.windows_script
                  : onboardingResult.linux_script,
              )
            }
            className={btn}
          >
            <Download
              className="w-3.5 h-3.5"
              aria-hidden="true"
            />{" "}
            {script}
          </button>
        </li>
        <li className="space-y-1.5">
          <p>
            {t(
              isWin
                ? "targets.installStep3Win"
                : "targets.installStep3Linux",
            )}
          </p>
          <div className="flex items-center gap-2 min-w-0">
            <code className="flex-1 min-w-0 px-2 py-1.5 rounded-lg bg-slate-950 text-sky-300 font-mono [overflow-wrap:anywhere]">
              {cmd}
            </code>
            <CopyButton text={cmd} />
          </div>
        </li>
      </ol>
      <p className="text-slate-600 dark:text-slate-400">
        {t("targets.installDone")}
      </p>
      <p className="text-amber-700 dark:text-amber-300">
        {t("targets.installKeyWarning")}
      </p>
      {/* Linux agent alternatively as a container: site relay or file drop into mounted folders. */}
      {!isWin && onboardingResult.docker_compose && (
        <details>
          <summary className="cursor-pointer font-semibold">
            {t("targets.dockerTitle")}
          </summary>
          <div className="pt-2 space-y-2">
            <p>{t("targets.dockerHint")}</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => downloadBinary(exe)}
                className={btn}
              >
                <Download
                  className="w-3.5 h-3.5"
                  aria-hidden="true"
                />{" "}
                {exe}
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    "docker-compose.yml",
                    onboardingResult.docker_compose!,
                  )
                }
                className={btn}
              >
                <Download
                  className="w-3.5 h-3.5"
                  aria-hidden="true"
                />{" "}
                {"docker-compose.yml"}
              </button>
            </div>
            <div className="flex items-center gap-2 min-w-0">
              <code className="flex-1 min-w-0 px-2 py-1.5 rounded-lg bg-slate-950 text-sky-300 font-mono [overflow-wrap:anywhere]">
                {dockerCmd}
              </code>
              <CopyButton text={dockerCmd} />
            </div>
            <p className="text-slate-600 dark:text-slate-400">
              {t("targets.dockerLimits")}
            </p>
          </div>
        </details>
      )}
      {onboardingResult.mtls_cert_pem && (
        <details>
          <summary className="cursor-pointer text-slate-600 dark:text-slate-400">
            {t("targets.installSingleFiles")}
          </summary>
          <div className="flex flex-wrap gap-2 pt-2">
            <button
              type="button"
              onClick={() =>
                downloadTextFile(
                  "agent.crt",
                  onboardingResult.mtls_cert_pem!,
                )
              }
              className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
            >
              agent.crt
            </button>
            {onboardingResult.mtls_key_pem && (
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    "agent.key",
                    onboardingResult.mtls_key_pem!,
                  )
                }
                className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
              >
                agent.key
              </button>
            )}
            {onboardingResult.mtls_chain_pem && (
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(
                    "ca.crt",
                    onboardingResult.mtls_chain_pem!,
                  )
                }
                className="px-2.5 py-1 rounded bg-slate-200 dark:bg-slate-800 cursor-pointer"
              >
                ca.crt
              </button>
            )}
          </div>
        </details>
      )}
    </div>
  );
}
