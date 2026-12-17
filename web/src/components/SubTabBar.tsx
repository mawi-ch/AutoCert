import React from "react";

export interface SubTabItem {
  id: string;
  label: string;
  count?: number;
  icon?: React.ReactNode;
  hidden?: boolean;
}

interface SubTabBarProps<T extends string> {
  tabs: SubTabItem[];
  activeId: T;
  onChange: (id: T) => void;
}

/** Sections of a page as a quiet line of tabs; the active one is underlined in the accent color. */
export function SubTabBar<T extends string>({ tabs, activeId, onChange }: SubTabBarProps<T>) {
  const visible = tabs.filter((t) => !t.hidden);
  return (
    <div role="tablist" className="flex flex-wrap items-end gap-x-1 border-b border-line">
      {visible.map((tab) => {
        const active = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.id as T)}
            className={`-mb-px inline-flex items-center gap-1.5 h-10 px-3 border-b-2 text-sm cursor-pointer transition-colors ${
              active
                ? "border-accent-ink text-ink font-semibold"
                : "border-transparent text-ink-muted font-medium hover:text-ink hover:border-line-strong"
            }`}
          >
            <span className={active ? "text-accent-ink" : "text-ink-faint"}>{tab.icon}</span>
            <span>{tab.label}</span>
            {typeof tab.count === "number" && (
              <span className="text-xs tabular-nums font-medium text-ink-faint">{tab.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
