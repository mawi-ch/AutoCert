import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { BookOpen, History, Search, X } from "lucide-react";
import { DocChapter, SystemDocsResponse, apiRequest, asArray } from "../../api";
import { useI18n } from "../../i18n";
import { MarkdownView } from "./MarkdownView";
import { outline, plainText, splitTarget, type OutlineEntry } from "./outline";

interface Props {
  open: boolean;
  /** Show this chapter (file name, optionally with "#anchor") or "changelog" directly when opening. */
  initialChapter?: string;
  onClose: () => void;
}

const CHANGELOG = "changelog";

export function HelpAndChangelogModal({ open, initialChapter, onClose }: Props) {
  const { t, lang } = useI18n();
  const [docsData, setDocsData] = useState<SystemDocsResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string>(CHANGELOG);
  // Where to scroll after the next render: an element id, or null for the top of the chapter.
  const [scrollTarget, setScrollTarget] = useState<{ anchor: string | null; seq: number }>({ anchor: null, seq: 0 });
  const [activeSection, setActiveSection] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  const contentRef = useRef<HTMLDivElement>(null);

  const go = useCallback((chapter: string | null, anchor: string | null) => {
    if (chapter) setSelectedId(chapter);
    setScrollTarget((s) => ({ anchor, seq: s.seq + 1 }));
  }, []);

  useEffect(() => {
    if (open && initialChapter) {
      const { chapter, anchor } = splitTarget(initialChapter);
      go(chapter, anchor);
      setQuery("");
    }
  }, [open, initialChapter, go]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    let cancelled = false;
    apiRequest<SystemDocsResponse>(`/api/v1/system/docs?lang=${encodeURIComponent(lang)}`)
      .then((res) => {
        if (!cancelled) setDocsData(res);
      })
      .catch((err) => {
        if (!cancelled) setError((err as Error).message);
      });
    return () => {
      cancelled = true;
    };
  }, [open, lang]);

  const allChapters: DocChapter[] = asArray(docsData?.chapters);
  const activeText =
    selectedId === CHANGELOG ? docsData?.changelog || "" : allChapters.find((c) => c.id === selectedId)?.content || "";
  const sections = useMemo(() => (selectedId === CHANGELOG ? [] : outline(activeText)), [selectedId, activeText]);

  // A new chapter starts at the top; a link or deep link scrolls to its section once the text is rendered.
  useLayoutEffect(() => {
    const box = contentRef.current;
    if (!box || !docsData) return;
    const el = scrollTarget.anchor ? box.querySelector<HTMLElement>(`[id="${CSS.escape(scrollTarget.anchor)}"]`) : null;
    if (el) el.scrollIntoView({ block: "start" });
    else box.scrollTo({ top: 0 });
    setActiveSection(scrollTarget.anchor);
  }, [scrollTarget, selectedId, docsData]);

  // The section whose heading was passed last is the current one.
  const onScroll = () => {
    const box = contentRef.current;
    if (!box) return;
    const limit = box.getBoundingClientRect().top + 48;
    let current: string | null = null;
    for (const s of sections) {
      const el = box.querySelector<HTMLElement>(`[id="${CSS.escape(s.id)}"]`);
      if (el && el.getBoundingClientRect().top <= limit) current = s.id;
    }
    setActiveSection(current);
  };

  if (!open) return null;

  const q = query.trim().toLowerCase();
  const matches = (s: string) => s.toLowerCase().includes(q);
  const chapters = allChapters.filter((c) => !q || matches(c.title) || matches(c.content));
  // While searching, sections whose heading or text matches are offered directly.
  const hits = (c: DocChapter): OutlineEntry[] =>
    q ? outline(c.content).filter((s) => s.level === 2 && (matches(s.text) || matches(s.body))) : [];

  const sectionLink = (chapterId: string, s: OutlineEntry, current: boolean) => (
    <li key={s.id}>
      <button
        type="button"
        onClick={() => go(chapterId, s.id)}
        aria-current={current ? "location" : undefined}
        className={`w-full text-left rounded-lg px-2 py-1 text-[11px] leading-snug cursor-pointer break-words ${
          s.level === 3 ? "pl-5" : ""
        } ${current ? "bg-accent-soft text-accent-ink font-semibold" : "text-ink-muted hover:bg-raised hover:text-ink"}`}
      >
        {s.text}
      </button>
    </li>
  );

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="help-modal-title"
      className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center md:p-4"
    >
      <div className="w-full max-w-6xl h-full md:h-[85vh] md:rounded-xl bg-surface border border-line shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-4 md:px-6 py-4 border-b border-line flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5 min-w-0">
            <BookOpen className="w-5 h-5 shrink-0 text-accent-ink" aria-hidden="true" />
            <div className="min-w-0">
              <h2 id="help-modal-title" className="text-base font-bold truncate">
                {t("help.autocertHelpManualChangelog")}
              </h2>
              <p className="text-xs text-ink-muted truncate">
                {t("help.documentationReleaseHistory")} ({docsData?.version || "..."})
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-label={t("system.modDialogClose")}
            onClick={onClose}
            className="p-2 rounded-xl hover:bg-raised text-ink-faint cursor-pointer"
          >
            <X className="w-5 h-5" aria-hidden="true" />
          </button>
        </div>

        {/* Narrow screens: chapter and section pickers instead of the sidebar */}
        <div className="md:hidden px-4 py-3 border-b border-line bg-canvas flex flex-col gap-2">
          <select
            aria-label={t("help.chooseChapter")}
            value={selectedId}
            onChange={(e) => go(e.target.value, null)}
            className="w-full min-w-0 px-3 py-2 rounded-lg bg-surface border border-line-strong text-sm"
          >
            <option value={CHANGELOG}>{t("help.changelogReleases")}</option>
            {allChapters.map((c) => (
              <option key={c.id} value={c.id}>
                {plainText(c.title)}
              </option>
            ))}
          </select>
          {sections.length > 0 && (
            <select
              aria-label={t("help.onThisPage")}
              value={activeSection ?? ""}
              onChange={(e) => go(null, e.target.value || null)}
              className="w-full min-w-0 px-3 py-2 rounded-lg bg-surface border border-line-strong text-sm"
            >
              <option value="">{t("help.onThisPage")}</option>
              {sections
                .filter((s) => s.level === 2)
                .map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.text}
                  </option>
                ))}
            </select>
          )}
        </div>

        {/* Body */}
        <div className="flex-1 flex min-h-0">
          {/* Sidebar */}
          <nav
            aria-label={t("help.manualChapters")}
            className="hidden md:flex w-72 shrink-0 border-r border-line bg-canvas p-4 flex-col gap-3 overflow-y-auto"
          >
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-ink-faint absolute left-3 top-2.5" aria-hidden="true" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("help.searchDocumentation")}
                aria-label={t("help.searchDocumentation")}
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-line-strong text-xs"
              />
            </div>

            <button
              type="button"
              onClick={() => go(CHANGELOG, null)}
              aria-current={selectedId === CHANGELOG ? "page" : undefined}
              className={`w-full flex items-center gap-2 px-3 py-2 rounded-xl text-xs font-semibold text-left cursor-pointer transition ${
                selectedId === CHANGELOG ? "bg-accent text-white" : "text-ink hover:bg-raised"
              }`}
            >
              <History className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>{t("help.changelogReleases")}</span>
            </button>

            <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-faint px-2 pt-2">
              {t("help.manualChapters")}
            </div>
            <ul className="space-y-1">
              {chapters.map((c) => {
                const active = selectedId === c.id;
                const list = q ? hits(c) : active ? sections : [];
                return (
                  <li key={c.id}>
                    <button
                      type="button"
                      onClick={() => go(c.id, null)}
                      aria-current={active ? "page" : undefined}
                      className={`w-full px-3 py-2 rounded-xl text-xs text-left cursor-pointer transition break-words ${
                        active ? "bg-accent text-white font-semibold" : "text-ink hover:bg-raised"
                      }`}
                    >
                      {plainText(c.title)}
                    </button>
                    {list.length > 0 && (
                      <ul aria-label={t("help.sectionsOf", { title: plainText(c.title) })} className="mt-1 mb-2 ml-2 pl-2 border-l border-line space-y-0.5">
                        {list.map((s) => sectionLink(c.id, s, active && activeSection === s.id))}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ul>
          </nav>

          {/* Content */}
          <div ref={contentRef} onScroll={onScroll} className="flex-1 min-w-0 p-4 md:p-6 overflow-y-auto">
            {error ? (
              <div className="p-4 rounded-xl bg-bad/15 text-bad-ink text-sm">
                {t("help.failedLoadDocumentation")} {error}
              </div>
            ) : !docsData ? (
              <p className="text-sm text-ink-faint">{t("help.loadingDocumentation")}</p>
            ) : (
              <div className="max-w-4xl">
                <MarkdownView text={activeText} onLink={go} />
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
