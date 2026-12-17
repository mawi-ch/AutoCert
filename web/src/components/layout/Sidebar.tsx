import { useState } from "react";
import { ChevronRight, Shield, X } from "lucide-react";
import { useI18n } from "../../i18n";
import type { TabKey } from "../../app/types";
import type { NavGroup } from "../../app/useNavGroups";

interface SidebarProps {
  groups: NavGroup[];
  activeTab: TabKey;
  version: string;
  /** Mobile: sidebar as an expandable menu. From `lg` on it is always visible. */
  open: boolean;
  onSelect: (tab: TabKey) => void;
  onClose: () => void;
  onOpenChangelog: () => void;
}

/** Folded state of the administration group, per browser. */
const foldKey = "autocert.navAdminOpen";

export function Sidebar({ groups, activeTab, version, open, onSelect, onClose, onOpenChangelog }: SidebarProps) {
  const { t } = useI18n();
  const [adminOpen, setAdminOpen] = useState(() => localStorage.getItem(foldKey) === "1");
  const toggleAdmin = () =>
    setAdminOpen((o) => {
      localStorage.setItem(foldKey, o ? "0" : "1");
      return !o;
    });

  return (
    <>
      {open && (
        <div className="fixed inset-0 z-30 bg-slate-950/60 backdrop-blur-[1px] lg:hidden" onClick={onClose} aria-hidden="true" />
      )}
      <aside
        id="app-sidebar"
        className={`fixed inset-y-0 left-0 z-40 w-64 shrink-0 overflow-y-auto border-r border-line bg-canvas flex flex-col p-3 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:z-auto lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center justify-between gap-2 px-2 h-10 mb-4">
          <div className="flex items-center gap-2 min-w-0 text-ink">
            <Shield className="w-5 h-5 shrink-0 text-accent-ink" aria-hidden="true" />
            <span className="font-semibold tracking-tight">AutoCert</span>
          </div>
          <button
            type="button"
            onClick={onOpenChangelog}
            aria-label={t("app.versionChangelog", { version })}
            title={t("app.versionChangelog", { version })}
            className="shrink-0 whitespace-nowrap px-1.5 py-0.5 text-[11px] font-mono rounded-md text-ink-faint border border-line hover:text-ink hover:border-line-strong cursor-pointer"
          >
            {version}
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label={t("app.closeMenu")}
            className="lg:hidden p-1.5 rounded-lg text-ink-muted hover:bg-raised cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav aria-label={t("app.mainNavigation")} className="space-y-5">
          {groups.map((grp, gi) => {
            // An active page or an alert inside keeps the folded group open.
            const forced = grp.items.some((it) => it.id === activeTab || it.alert);
            const shown = !grp.collapsible || adminOpen || forced;
            return (
              <div key={grp.title ?? gi}>
                {grp.title &&
                  (grp.collapsible ? (
                    <button
                      type="button"
                      onClick={toggleAdmin}
                      disabled={forced}
                      aria-expanded={shown}
                      className="w-full flex items-center gap-1 px-2.5 mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-faint hover:text-ink-muted cursor-pointer disabled:cursor-default"
                    >
                      <ChevronRight className={`w-3 h-3 transition-transform ${shown ? "rotate-90" : ""}`} aria-hidden="true" />
                      {grp.title}
                    </button>
                  ) : (
                    <div className="px-2.5 mb-1 text-[11px] font-semibold uppercase tracking-wider text-ink-faint">{grp.title}</div>
                  ))}
                {shown && (
                  <div className="space-y-px">
                    {grp.items.map((item) => {
                      const active = activeTab === item.id;
                      return (
                        <button
                          key={item.id}
                          type="button"
                          onClick={() => onSelect(item.id)}
                          aria-current={active ? "page" : undefined}
                          className={`relative w-full flex items-center justify-between h-9 px-2.5 rounded-lg text-sm transition-colors cursor-pointer ${
                            active
                              ? "bg-accent-soft text-ink font-semibold before:absolute before:left-0 before:top-2 before:bottom-2 before:w-0.5 before:rounded-full before:bg-accent-ink"
                              : "text-ink-muted font-medium hover:bg-raised hover:text-ink"
                          }`}
                        >
                          <span className="flex items-center gap-2.5 min-w-0">
                            <span className={`shrink-0 ${active ? "text-accent-ink" : ""}`} aria-hidden="true">
                              {item.icon}
                            </span>
                            <span className="truncate">{item.label}</span>
                          </span>
                          {item.badge && (
                            <span
                              className={`shrink-0 ml-2 px-1.5 min-w-5 text-center text-[11px] leading-5 rounded-md tabular-nums font-medium ${
                                item.alert ? "bg-amber-500 text-slate-950" : "text-ink-faint"
                              }`}
                            >
                              {item.badge}
                            </span>
                          )}
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </nav>
      </aside>
    </>
  );
}
