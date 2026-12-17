import { CheckCircle2, XCircle } from "lucide-react";
import type { ToastMsg } from "../../app/types";

/**
 * Messages at the top right below the top bar: never over the action buttons at the bottom of side panels and
 * dialogs (Done, Save, Next). Screen readers get them as a live region.
 */
export function ToastStack({ toasts }: { toasts: ToastMsg[] }) {
  return (
    <div
      className="pointer-events-none fixed top-16 right-4 left-4 sm:left-auto z-[70] flex flex-col items-end gap-2.5 sm:max-w-md"
      role="region"
      aria-live="polite"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role={toast.kind === "err" ? "alert" : "status"}
          className={`pointer-events-auto flex w-full items-start gap-3 px-4 py-3 rounded-xl shadow-xl border text-sm font-medium backdrop-blur-md ${
            toast.kind === "ok"
              ? "bg-emerald-950/90 border-emerald-500/40 text-emerald-200"
              : "bg-rose-950/90 border-rose-500/40 text-rose-200"
          }`}
        >
          {toast.kind === "ok" ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
          ) : (
            <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" aria-hidden="true" />
          )}
          <span className="break-words min-w-0">{toast.text}</span>
        </div>
      ))}
    </div>
  );
}
