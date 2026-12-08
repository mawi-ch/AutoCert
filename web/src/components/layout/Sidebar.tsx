import { Shield, Sparkles, X } from "lucide-react";
import { useI18n } from "../../i18n";
import type { TabKey } from "../../app/types";
import type { NavGroup } from "../../app/useNavGroups";

interface SidebarProps {
  groups: NavGroup[];
  activeTab: TabKey;
  version: string;
  /** Mobile: Seitenleiste als ausklappbares Menü. Ab `lg` ist sie immer sichtbar. */
  open: boolean;
  onSelect: (tab: TabKey) => void;
  onClose: () => void;
  onOpenChangelog: () => void;
}

export function Sidebar({ groups, activeTab, version, open, onSelect, onClose, onOpenChangelog }: SidebarProps) {
  const { t } = useI18n();
  return (
    <>
      {open && (
        <div className="fixed inset-0 z-30 bg-slate-950/60 backdrop-blur-[1px] lg:hidden" onClick={onClose} aria-hidden="true" />
      )}
      <aside
        id="app-sidebar"
        className={`fixed inset-y-0 left-0 z-40 w-72 shrink-0 overflow-y-auto border-r border-slate-200 dark:border-slate-800/80 bg-white dark:bg-slate-900 flex flex-col justify-between p-4 transition-transform duration-200 lg:sticky lg:top-0 lg:h-screen lg:z-auto lg:translate-x-0 ${
          open ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div>
          <div className="flex items-center justify-between gap-2 px-2 py-2 mb-6">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-9 h-9 shrink-0 rounded-xl bg-sky-500/15 border border-sky-500/30 flex items-center justify-center text-sky-500 dark:text-sky-400">
                <Shield className="w-5 h-5" aria-hidden="true" />
              </div>
              <div className="font-bold tracking-tight text-base min-w-0">AutoCert</div>
            </div>
            <button
              type="button"
              onClick={onOpenChangelog}
              aria-label={t("app.versionChangelog", { version })}
              title={t("app.versionChangelog", { version })}
              className="shrink-0 whitespace-nowrap px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-100 text-amber-900 dark:bg-amber-500/25 dark:text-amber-200 border border-amber-400/50 hover:underline cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-500"
            >
              {version}
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label={t("app.closeMenu")}
              className="lg:hidden p-1.5 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav aria-label={t("app.mainNavigation")} className="space-y-4">
            {groups.map((grp) => (
              <div key={grp.title}>
                <div className="px-3 mb-1 text-[10px] font-bold uppercase tracking-wider text-slate-400 dark:text-slate-500">
                  {grp.title}
                </div>
                <div className="space-y-0.5">
                  {grp.items.map((item) => {
                    const active = activeTab === item.id;
                    return (
                      <button
                        key={item.id}
                        onClick={() => onSelect(item.id)}
                        aria-current={active ? "page" : undefined}
                        className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-sm font-medium transition cursor-pointer ${
                          active
                            ? "bg-sky-500/15 text-sky-600 dark:text-sky-300 border border-sky-500/30"
                            : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 border border-transparent"
                        }`}
                      >
                        <span className="flex items-center gap-2.5 min-w-0">
                          <span className="shrink-0" aria-hidden="true">
                            {item.icon}
                          </span>
                          <span className="truncate">{item.label}</span>
                        </span>
                        {item.badge && (
                          <span
                            className={`shrink-0 ml-2 px-2 py-0.5 text-[11px] rounded-full font-semibold ${
                              item.alert
                                ? "bg-amber-500 text-slate-950 animate-pulse motion-reduce:animate-none"
                                : "bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300"
                            }`}
                          >
                            {item.badge}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>
        </div>

        <div className="mt-6 p-3.5 rounded-xl bg-slate-100 dark:bg-slate-950/80 border border-slate-200 dark:border-slate-800 text-xs space-y-1.5">
          <div className="flex items-center gap-1.5 font-semibold text-sky-600 dark:text-sky-400">
            <Sparkles className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{t("app.systemStatus")}</span>
          </div>
          <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
            {t("app.activeVersion")} <strong>{version}</strong>
          </p>
        </div>
      </aside>
    </>
  );
}
