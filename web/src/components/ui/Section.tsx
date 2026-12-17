import type { ReactNode } from "react";

/** Width of every settings or form page (lists, tables and matrices use the full width). */
export const formWidth = "max-w-5xl";

/** A settings block: the same header as ListPanel (title, one sentence, action right), then padded content. */
export function Section({
  title,
  hint,
  action,
  className = "",
  children,
}: {
  title: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  return (
    <section className={`rounded-xl border border-line bg-surface min-w-0 ${className}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 min-h-14 border-b border-line">
        <div className="min-w-0">
          <h3 className="text-sm font-semibold flex items-center gap-2">{title}</h3>
          {hint && <p className="text-xs text-ink-muted mt-0.5">{hint}</p>}
        </div>
        {action}
      </div>
      <div className="px-5 py-4 space-y-4">{children}</div>
    </section>
  );
}
