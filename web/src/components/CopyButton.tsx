import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { useI18n } from "../i18n";

/** Copies text to the clipboard and briefly shows a check mark; without label only as an icon. */
export function CopyButton({
  text,
  label,
  className = "",
}: {
  text: string;
  label?: string;
  className?: string;
}) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  const Icon = done ? Check : Copy;
  return (
    <button
      type="button"
      aria-label={label ? undefined : t("app.copyClipboard")}
      title={t("app.copyClipboard")}
      onClick={() => {
        void navigator.clipboard?.writeText(text).then(() => {
          setDone(true);
          setTimeout(() => setDone(false), 1500);
        });
      }}
      className={`shrink-0 inline-flex items-center gap-1 px-2 py-1.5 rounded-lg bg-slate-100 dark:bg-slate-800 hover:bg-sky-600 hover:text-white text-xs font-semibold cursor-pointer ${className}`}
    >
      <Icon
        className={`w-3.5 h-3.5 ${done ? "text-emerald-500" : ""}`}
        aria-hidden="true"
      />
      {label}
      <span className="sr-only" aria-live="polite">
        {done ? t("common.copied") : ""}
      </span>
    </button>
  );
}
