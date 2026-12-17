import type { ReactNode } from "react";
import { AlertTriangle, OctagonAlert } from "lucide-react";

const TONES = {
  danger: {
    box: "border-rose-500 bg-rose-50 text-rose-950 dark:bg-rose-950/60 dark:text-rose-50",
    icon: "text-rose-600 dark:text-rose-400",
    button: "bg-rose-600 hover:bg-rose-500",
    Icon: OctagonAlert,
  },
  warning: {
    box: "border-amber-500 bg-amber-50 text-amber-950 dark:bg-amber-950/50 dark:text-amber-50",
    icon: "text-amber-600 dark:text-amber-400",
    button: "bg-amber-600 hover:bg-amber-500",
    Icon: AlertTriangle,
  },
} as const;

/** Prominent notice for settings with far-reaching consequences (strong border, title, optional action). */
export function Callout({
  tone,
  title,
  children,
  action,
}: {
  tone: keyof typeof TONES;
  title: string;
  children?: ReactNode;
  action?: { label: string; onClick: () => void };
}) {
  const s = TONES[tone];
  return (
    <div
      role={tone === "danger" ? "alert" : "status"}
      className={`flex flex-wrap items-start gap-3 p-4 rounded-xl border border-l-[6px] ${s.box}`}
    >
      <s.Icon
        className={`w-5 h-5 mt-0.5 shrink-0 ${s.icon}`}
        aria-hidden="true"
      />
      <div className="min-w-0 flex-1 basis-64 space-y-1 break-words">
        <div className="text-sm font-bold">{title}</div>
        {children && <div className="text-sm">{children}</div>}
      </div>
      {action && (
        <button
          type="button"
          onClick={action.onClick}
          className={`shrink-0 px-3.5 py-2 rounded-lg text-white text-xs font-semibold cursor-pointer ${s.button}`}
        >
          {action.label}
        </button>
      )}
    </div>
  );
}
