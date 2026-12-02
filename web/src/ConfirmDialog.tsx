import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { AlertTriangle } from "lucide-react";

export interface ConfirmOptions {
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  /** Rote Darstellung für unumkehrbare Aktionen (Standard: true). */
  danger?: boolean;
  /** Der Benutzer muss diesen Text exakt eintippen (z. B. den CN), bevor bestätigt werden kann. */
  requireText?: string;
  /** Optionale Auswahl (z. B. Widerrufsgrund); der gewählte Wert wird zurückgegeben. */
  select?: { label: string; options: { value: string; label: string }[]; defaultValue: string };
}

export interface ConfirmResult {
  ok: boolean;
  value?: string;
}

type ConfirmFn = (opts: ConfirmOptions) => Promise<ConfirmResult>;

const ConfirmContext = createContext<ConfirmFn>(async () => ({ ok: window.confirm("Bestätigen?") }));

/** `const confirm = useConfirm(); if (!(await confirm({...})).ok) return;` */
export function useConfirm(): ConfirmFn {
  return useContext(ConfirmContext);
}

interface Pending {
  opts: ConfirmOptions;
  resolve: (r: ConfirmResult) => void;
}

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [pending, setPending] = useState<Pending | null>(null);

  const confirm = useCallback<ConfirmFn>(
    (opts) =>
      new Promise<ConfirmResult>((resolve) => {
        setPending((prev) => {
          prev?.resolve({ ok: false }); // ein zweiter Dialog schliesst den ersten als "abgebrochen"
          return { opts, resolve };
        });
      }),
    []
  );

  const close = (r: ConfirmResult) => {
    pending?.resolve(r);
    setPending(null);
  };

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      {pending && <Dialog key={pending.opts.title + String(pending.opts.requireText)} opts={pending.opts} onClose={close} />}
    </ConfirmContext.Provider>
  );
}

function Dialog({ opts, onClose }: { opts: ConfirmOptions; onClose: (r: ConfirmResult) => void }) {
  const lang = localStorage.getItem("autocert_lang") === "en" ? "en" : "de";
  const titleId = useId();
  const descId = useId();
  const [typed, setTyped] = useState("");
  const [selected, setSelected] = useState(opts.select?.defaultValue ?? "");
  const dialogRef = useRef<HTMLDivElement>(null);
  const firstFocus = useRef<HTMLElement | null>(null);
  const danger = opts.danger !== false;
  const textOk = !opts.requireText || typed.trim() === opts.requireText;

  // Fokus in den Dialog setzen, danach an das auslösende Element zurückgeben.
  useEffect(() => {
    const previously = document.activeElement as HTMLElement | null;
    firstFocus.current?.focus();
    return () => previously?.focus?.();
  }, []);

  function onKeyDown(e: ReactKeyboardEvent) {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose({ ok: false });
      return;
    }
    if (e.key !== "Tab" || !dialogRef.current) return;
    // Einfache Fokusfalle: Tab bleibt im Dialog.
    const items = Array.from(
      dialogRef.current.querySelectorAll<HTMLElement>("button:not([disabled]), input, select, [href]")
    );
    if (items.length === 0) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  }

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-slate-950/70 backdrop-blur-sm"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose({ ok: false });
      }}
    >
      <div
        ref={dialogRef}
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        onKeyDown={onKeyDown}
        className="w-full max-w-md rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 shadow-2xl p-5 space-y-4"
      >
        <div className="flex items-start gap-3">
          <div className={`mt-0.5 p-2 rounded-xl ${danger ? "bg-rose-500/15 text-rose-400" : "bg-sky-500/15 text-sky-400"}`}>
            <AlertTriangle className="w-5 h-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <h2 id={titleId} className="text-base font-semibold">
              {opts.title}
            </h2>
            <div id={descId} className="mt-1 text-sm text-slate-600 dark:text-slate-300 break-words">
              {opts.message}
            </div>
          </div>
        </div>

        {opts.select && (
          <label className="block text-xs font-medium">
            {opts.select.label}
            <select
              value={selected}
              onChange={(e) => setSelected(e.target.value)}
              className="mt-1 w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm"
            >
              {opts.select.options.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </label>
        )}

        {opts.requireText && (
          <label className="block text-xs font-medium">
            {lang === "en" ? "Type to confirm:" : "Zur Bestätigung eintippen:"}{" "}
            <code className="px-1 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono">{opts.requireText}</code>
            <input
              ref={(el) => {
                firstFocus.current = el;
              }}
              value={typed}
              onChange={(e) => setTyped(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              className="mt-1 w-full px-3 py-2 rounded-xl bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 text-sm font-mono"
            />
          </label>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            ref={(el) => {
              // Sichere Voreinstellung: Fokus auf "Abbrechen", ausser ein Text muss eingetippt werden.
              if (!opts.requireText) firstFocus.current = el;
            }}
            onClick={() => onClose({ ok: false })}
            className="px-4 py-2 rounded-xl bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-sm font-medium cursor-pointer"
          >
            {lang === "en" ? "Cancel" : "Abbrechen"}
          </button>
          <button
            disabled={!textOk}
            onClick={() => onClose({ ok: true, value: selected })}
            className={`px-4 py-2 rounded-xl text-white text-sm font-semibold disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer ${
              danger ? "bg-rose-600 hover:bg-rose-500" : "bg-sky-600 hover:bg-sky-500"
            }`}
          >
            {opts.confirmLabel ?? (lang === "en" ? "Confirm" : "Bestätigen")}
          </button>
        </div>
      </div>
    </div>
  );
}
