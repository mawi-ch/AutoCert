import { useMemo, useState } from "react";
import { Search } from "lucide-react";
import { useI18n, type MessageKey } from "../i18n";
import { useApp } from "../app/AppContext";
import type { NavGroup } from "../app/useNavGroups";
import type { TabKey } from "../app/types";

interface Hit {
  key: string;
  kind: MessageKey;
  label: string;
  detail?: string;
  tab: TabKey;
  sub?: string;
}

/** Quick search (Ctrl+K): pages, certificates, target systems and CAs; arrow keys, Enter, Escape. */
export function CommandPalette({ groups, onClose }: { groups: NavGroup[]; onClose: () => void }) {
  const { t } = useI18n();
  const { certs, targets, cas, navigate } = useApp();
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);

  const all = useMemo<Hit[]>(
    () => [
      ...groups.flatMap((g) =>
        g.items.map((it) => ({
          key: "p" + it.id,
          kind: "app.searchKindPage" as MessageKey,
          // "Public" alone is ambiguous in search results; the group names the context.
          label: g.title ? `${g.title} › ${it.label}` : it.label,
          tab: it.id,
        })),
      ),
      ...certs.map((c) => ({
        key: "c" + c.id,
        kind: "app.searchKindCert" as MessageKey,
        label: c.name,
        detail: c.common_name,
        tab: "vault" as TabKey,
        sub: c.id,
      })),
      ...targets.map((tg) => ({
        key: "t" + tg.id,
        kind: "app.searchKindTarget" as MessageKey,
        label: tg.name,
        detail: tg.connector_type,
        tab: "targets" as TabKey,
      })),
      ...cas.map((ca) => ({
        key: "a" + ca.id,
        kind: "app.searchKindCa" as MessageKey,
        label: ca.common_name,
        detail: ca.slug,
        tab: "pki" as TabKey,
      })),
    ],
    [groups, certs, targets, cas],
  );
  const needle = q.trim().toLowerCase();
  // Without input only the pages, otherwise the first 12 matches across everything.
  const list = needle
    ? all.filter((h) => `${h.label} ${h.detail ?? ""}`.toLowerCase().includes(needle)).slice(0, 12)
    : all.filter((h) => h.key.startsWith("p"));
  const sel = Math.min(active, Math.max(list.length - 1, 0));

  function go(h: Hit | undefined) {
    if (!h) return;
    navigate(h.tab, h.sub);
    onClose();
  }

  return (
    <div
      className="fixed inset-0 z-[60] bg-slate-950/60 backdrop-blur-sm flex items-start justify-center p-4 pt-[12vh]"
      onMouseDown={(e) => e.target === e.currentTarget && onClose()}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t("app.searchTitle")}
        className="w-full max-w-xl rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2 px-4 border-b border-slate-200 dark:border-slate-800">
          <Search className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
          <input
            autoFocus
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "Escape") onClose();
              else if (e.key === "ArrowDown") setActive(Math.min(sel + 1, list.length - 1));
              else if (e.key === "ArrowUp") setActive(Math.max(sel - 1, 0));
              else if (e.key === "Enter") go(list[sel]);
              else if (e.key === "Tab")
                e.preventDefault(); // focus stays in the dialog
              else return;
              e.preventDefault();
            }}
            placeholder={t("app.searchPlaceholder")}
            aria-label={t("app.searchTitle")}
            role="combobox"
            aria-expanded="true"
            aria-controls="cmdk-list"
            aria-activedescendant={list[sel] ? "cmdk-" + list[sel].key : undefined}
            className="w-full min-w-0 py-3 bg-transparent text-sm focus:outline-none"
          />
        </div>
        <ul id="cmdk-list" role="listbox" className="max-h-[50vh] overflow-y-auto p-2">
          {list.length === 0 && <li className="px-3 py-4 text-sm text-slate-500">{t("app.searchNoResults")}</li>}
          {list.map((h, i) => (
            <li
              key={h.key}
              id={"cmdk-" + h.key}
              role="option"
              aria-selected={i === sel}
              onMouseEnter={() => setActive(i)}
              onClick={() => go(h)}
              className={`flex items-center justify-between gap-3 px-3 py-2 rounded-xl text-sm cursor-pointer ${
                i === sel ? "bg-sky-600 text-white" : "text-slate-700 dark:text-slate-300"
              }`}
            >
              <span className="min-w-0 truncate">
                <span className="font-medium">{h.label}</span>
                {h.detail && (
                  <span className={`ml-2 text-xs ${i === sel ? "text-sky-100" : "text-slate-500"}`}>{h.detail}</span>
                )}
              </span>
              <span className={`shrink-0 text-[11px] ${i === sel ? "text-sky-100" : "text-slate-400"}`}>
                {t(h.kind)}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
