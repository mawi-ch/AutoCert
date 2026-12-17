import type { ReactNode } from "react";
import { AlertTriangle, OctagonAlert } from "lucide-react";
import { Button } from "./ui/Button";

const TONES = {
  danger: {
    box: "border-bad/40 bg-bad/15 text-bad-ink",
    icon: "text-bad-ink",
    Icon: OctagonAlert,
  },
  warning: {
    box: "border-warn/40 bg-warn/15 text-warn-ink",
    icon: "text-warn-ink",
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
        <Button variant={tone === "danger" ? "danger" : "primary"} size="sm" className="shrink-0" onClick={action.onClick}>
          {action.label}
        </Button>
      )}
    </div>
  );
}
