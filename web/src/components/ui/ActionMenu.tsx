import type { ReactNode } from "react";
import { ChevronDown } from "lucide-react";
import { buttonClass } from "./Button";

export interface ActionMenuItem {
  icon: ReactNode;
  label: string;
  hint: string;
  onSelect: () => void;
}

/** Button with a short list of choices, each with one line of explanation. Esc closes and returns focus. */
export function ActionMenu({
  label,
  icon,
  items,
  variant = "primary",
}: {
  label: string;
  icon?: ReactNode;
  items: ActionMenuItem[];
  variant?: "primary" | "secondary";
}) {
  return (
    <details
      className="relative"
      onKeyDown={(e) => {
        if (e.key !== "Escape") return;
        e.currentTarget.removeAttribute("open");
        e.currentTarget.querySelector("summary")?.focus();
      }}
    >
      <summary className={`summary-plain list-none [&::-webkit-details-marker]:hidden ${buttonClass(variant, "sm")}`}>
        {icon}
        {label}
        <ChevronDown className="w-3.5 h-3.5 opacity-70" aria-hidden="true" />
      </summary>
      <div className="absolute right-0 z-30 mt-1.5 w-80 max-w-[calc(100vw-2rem)] p-1 rounded-xl bg-surface border border-line-strong shadow-lg shadow-black/10">
        {items.map((o) => (
          <button
            key={o.label}
            type="button"
            onClick={(e) => {
              e.currentTarget.closest("details")?.removeAttribute("open");
              o.onSelect();
            }}
            className="w-full flex items-start gap-2.5 px-3 py-2 rounded-lg text-left hover:bg-raised cursor-pointer"
          >
            <span className="mt-0.5 text-accent-ink [&>svg]:w-4 [&>svg]:h-4" aria-hidden="true">
              {o.icon}
            </span>
            <span className="min-w-0">
              <span className="block text-sm font-semibold text-ink">{o.label}</span>
              <span className="block text-xs text-ink-muted">{o.hint}</span>
            </span>
          </button>
        ))}
      </div>
    </details>
  );
}
