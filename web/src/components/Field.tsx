import React from "react";

/** Form field with a visible label and optional help text; placeholders only as an example. */
export function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="block text-xs font-medium min-w-0">
      <span className="block mb-1">{label}</span>
      {children}
      {hint && <span className="block mt-1 font-normal text-[11px] text-slate-500 dark:text-slate-400 break-words">{hint}</span>}
    </label>
  );
}
