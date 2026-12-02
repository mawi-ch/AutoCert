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

export function SubTabBar<T extends string>({ tabs, activeId, onChange }: SubTabBarProps<T>) {
  const visible = tabs.filter((t) => !t.hidden);
  return (
    <div
      role="tablist"
      className="inline-flex flex-wrap items-center gap-1 p-1.5 rounded-2xl bg-slate-200/80 dark:bg-slate-900 border border-slate-300/80 dark:border-slate-800 shadow-inner"
    >
      {visible.map((tab) => {
        const active = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.id as T)}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer transition-all ${
              active
                ? "bg-sky-600 text-white shadow-sm"
                : "text-slate-700 dark:text-slate-300 hover:bg-white/75 dark:hover:bg-slate-800/80 hover:text-slate-900 dark:hover:text-white"
            }`}
          >
            {tab.icon}
            <span>{tab.label}</span>
            {typeof tab.count === "number" && (
              <span
                className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold leading-none ${
                  active
                    ? "bg-white/20 text-white"
                    : "bg-slate-300/80 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                }`}
              >
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
