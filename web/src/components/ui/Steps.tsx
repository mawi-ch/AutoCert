import type { ReactNode } from "react";
import { Info } from "lucide-react";
import { useI18n } from "../../i18n";

export const fieldInput =
  "w-full min-w-0 h-9 px-3 rounded-lg bg-inset border border-line-strong text-sm text-ink placeholder:text-ink-faint focus:outline-none focus:border-accent-ink";
export const fieldLabel = "block text-xs font-medium text-ink-muted mb-1";

/** Progress of a guided flow; earlier steps stay reachable, later ones only through "Next" so nothing is skipped. */
export function StepBar({ steps, step, onStep, locked }: { steps: string[]; step: number; onStep: (i: number) => void; locked?: boolean }) {
  const { t } = useI18n();
  return (
    <ol className="grid gap-1.5" style={{ gridTemplateColumns: `repeat(${steps.length}, minmax(0, 1fr))` }} aria-label={t("wizard.steps")}>
      {steps.map((s, i) => (
        <li key={s}>
          <button
            type="button"
            disabled={i > step || locked}
            onClick={() => onStep(i)}
            aria-current={i === step ? "step" : undefined}
            className="w-full text-left cursor-pointer disabled:cursor-default"
          >
            <span className={`block h-1 rounded-full ${i <= step ? "bg-accent-ink" : "bg-line-strong"}`} />
            <span className={`block mt-1.5 text-xs truncate ${i === step ? "text-ink font-semibold" : "text-ink-faint"}`}>
              {i + 1}. {s}
            </span>
          </button>
        </li>
      ))}
    </ol>
  );
}

/** The one hint of a step, optionally with a link into the manual. */
export function Hint({ children, onMore }: { children: ReactNode; onMore?: () => void }) {
  const { t } = useI18n();
  return (
    <p className="flex items-start gap-2 text-sm text-ink-muted">
      <Info className="w-4 h-4 mt-0.5 shrink-0 text-accent-ink" aria-hidden="true" />
      <span className="min-w-0">
        {children}{" "}
        {onMore && (
          <button type="button" onClick={onMore} className="text-accent-ink hover:underline cursor-pointer">
            {t("targets.connectMore")}
          </button>
        )}
      </span>
    </p>
  );
}
