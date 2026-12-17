import { useId, type FormEvent, type ReactNode } from "react";
import { useI18n } from "../../i18n";
import { Button } from "./Button";
import { SidePanel } from "./SidePanel";

/** Row padding of a ListPanel row. */
export const listRow = "px-5 py-3";

/**
 * A list as the main content of a view: title with count, the "New …" action on the right, rows divided by
 * lines (no card per row). Without rows, `empty` says what is missing and names the next step.
 */
export function ListPanel({
  title,
  hint,
  count,
  action,
  empty,
  table,
  children,
}: {
  title: ReactNode;
  /** One sentence under the title: what the list is for. */
  hint?: ReactNode;
  count?: number;
  action?: ReactNode;
  empty?: ReactNode;
  /** Children are a table, not list rows. */
  table?: boolean;
  children?: ReactNode;
}) {
  return (
    <section className="rounded-xl border border-line bg-surface min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 min-h-14 border-b border-line">
        <h3 className="text-sm font-semibold">
          {title}
          {count !== undefined && <span className="ml-1.5 text-ink-faint font-normal tabular-nums">{count}</span>}
        </h3>
        {action}
      </div>
      {hint && <p className="px-5 pt-3 text-xs text-ink-muted">{hint}</p>}
      {empty ? (
        <div className="px-5 py-10 text-center text-sm text-ink-muted space-y-3">{empty}</div>
      ) : table ? (
        <div className="overflow-x-auto px-5 pb-2">{children}</div>
      ) : (
        <ul className="divide-y divide-line">{children}</ul>
      )}
    </section>
  );
}

/** Create form in a side panel next to its list: Cancel left, the submit action right. */
export function FormPanel({
  title,
  submitLabel,
  busy,
  onSubmit,
  onClose,
  children,
}: {
  title: ReactNode;
  submitLabel: string;
  busy?: boolean;
  onSubmit: (e: FormEvent) => void;
  onClose: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const id = useId();
  return (
    <SidePanel
      title={title}
      onClose={onClose}
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t("confirm.cancel")}
          </Button>
          <Button variant="primary" type="submit" form={id} disabled={busy}>
            {submitLabel}
          </Button>
        </>
      }
    >
      <form id={id} onSubmit={onSubmit} className="space-y-4">
        {children}
      </form>
    </SidePanel>
  );
}
