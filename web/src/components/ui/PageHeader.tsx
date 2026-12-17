import type { ReactNode } from "react";

/** Page title with one sentence of context; the main action of the page sits on the right. */
export function PageHeader({
  icon,
  title,
  description,
  actions,
}: {
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="min-w-0 space-y-1">
        <h2 className="text-[22px] leading-7 font-semibold tracking-tight text-ink flex items-center gap-2.5 break-words [text-wrap:balance]">
          {icon && (
            <span className="shrink-0 text-ink-faint [&>svg]:w-5 [&>svg]:h-5" aria-hidden="true">
              {icon}
            </span>
          )}
          {title}
        </h2>
        {description && <p className="text-sm text-ink-muted max-w-3xl [text-wrap:pretty]">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}
