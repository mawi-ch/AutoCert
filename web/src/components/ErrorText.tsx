import { useI18n, type MessageKey } from "../i18n";
import { errorHint, type ErrorHint } from "../lib/certState";

const texts: Record<ErrorHint, [MessageKey, MessageKey]> = {
  hostkey: ["common.errHostKey", "common.errHostKeyFix"],
  path: ["common.errPath", "common.errPathFix"],
  command: ["common.errCommand", "common.errCommandFix"],
  reload: ["common.errReload", "common.errReloadFix"],
  decrypt: ["common.errDecrypt", "common.errDecryptFix"],
  disk: ["common.errDisk", "common.errDiskFix"],
  dns: ["common.errDns", "common.errDnsFix"],
  refused: ["common.errRefused", "common.errRefusedFix"],
  timeout: ["common.errTimeout", "common.errTimeoutFix"],
  auth: ["common.errAuth", "common.errAuthFix"],
  tls: ["common.errTls", "common.errTlsFix"],
};

/** A technical error as cause + what to do, when it is a known one; the raw text stays one click away. */
export function ErrorText({ text, prefix }: { text: string; prefix?: string }) {
  const { t } = useI18n();
  const hint = errorHint(text);
  if (!hint) return <span className="break-words [overflow-wrap:anywhere]">{prefix ? `${prefix}: ${text}` : text}</span>;
  const [cause, fix] = texts[hint];
  return (
    <span className="block min-w-0">
      <span className="block font-medium">{prefix ? `${prefix}: ${t(cause)}` : t(cause)}</span>
      <span className="block text-ink-muted">{t(fix)}</span>
      <details className="mt-0.5 text-ink-faint">
        <summary className="cursor-pointer w-fit">{t("common.errTechnical")}</summary>
        <code className="block mt-1 [overflow-wrap:anywhere]">{text}</code>
      </details>
    </span>
  );
}

/** Only cause + what to do (for places that already show the raw text); nothing for unknown errors. */
export function ErrorHintLine({ text }: { text?: string }) {
  const { t } = useI18n();
  const hint = errorHint(text);
  if (!hint) return null;
  const [cause, fix] = texts[hint];
  return (
    <span className="block text-ink-muted">
      {t(cause)} {t(fix)}
    </span>
  );
}
