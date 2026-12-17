import { useI18n } from "../i18n";
import { ErrorText } from "./ErrorText";

/**
 * Last rollout or publication in words; the server stores "ok", "ok: …", "error: …" or "queued_for_agent:<job>".
 * `idle` is shown before the first run.
 */
export function DeployStatus({ status, idle }: { status?: string; idle?: string }) {
  const { t } = useI18n();
  const [text, tone] = !status
    ? [idle ?? t("targets.readyDeployedYet"), "text-ink-faint"]
    : status.startsWith("queued_for_agent:")
      ? [t("targets.statusQueued"), "text-ink-muted"]
      : status.startsWith("error: ")
        ? [<ErrorText prefix={t("targets.statusFailed")} text={status.slice(7)} />, "text-rose-700 dark:text-rose-300"]
        : status === "ok"
          ? [t("targets.statusOkPlain"), "text-emerald-700 dark:text-emerald-300"]
          : status.startsWith("ok: ")
            ? [t("targets.statusOk", { detail: status.slice(4) }), "text-emerald-700 dark:text-emerald-300"]
            : [status, "text-ink-faint"];
  return <div className={`text-xs mt-0.5 break-words ${tone}`}>{text}</div>;
}
