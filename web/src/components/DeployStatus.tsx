import { useI18n } from "../i18n";
import { ErrorText } from "./ErrorText";

/**
 * Last rollout or publication in words: status is "ok", "error" or "queued_for_agent:<job>", message what happened
 * (already translated by the server). `idle` is shown before the first run.
 */
export function DeployStatus({ status, message, idle }: { status?: string; message?: string; idle?: string }) {
  const { t } = useI18n();
  const [text, tone] = !status
    ? [idle ?? t("targets.readyDeployedYet"), "text-ink-faint"]
    : status.startsWith("queued_for_agent:")
      ? [t("targets.statusQueued"), "text-ink-muted"]
      : status === "error"
        ? [<ErrorText prefix={t("targets.statusFailed")} text={message ?? ""} />, "text-rose-700 dark:text-rose-300"]
        : message
          ? [t("targets.statusOk", { detail: message }), "text-emerald-700 dark:text-emerald-300"]
          : [t("targets.statusOkPlain"), "text-emerald-700 dark:text-emerald-300"];
  return <div className={`text-xs mt-0.5 break-words ${tone}`}>{text}</div>;
}
