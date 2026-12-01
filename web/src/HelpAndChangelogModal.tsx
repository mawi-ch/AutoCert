import React, { useEffect, useState } from "react";
import { BookOpen, History, Search, X } from "lucide-react";
import { DocChapter, SystemDocsResponse, apiRequest, asArray } from "./api";

interface Props {
  open: boolean;
  onClose: () => void;
}

export function HelpAndChangelogModal({ open, onClose }: Props) {
  const [docsData, setDocsData] = useState<SystemDocsResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string>("changelog");
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open || docsData) return;
    apiRequest<SystemDocsResponse>("/api/v1/system/docs")
      .then((res) => setDocsData(res))
      .catch((err) => setError((err as Error).message));
  }, [open, docsData]);

  if (!open) return null;

  const chapters: DocChapter[] = asArray(docsData?.chapters).filter(
    (c) =>
      !query.trim() ||
      c.title.toLowerCase().includes(query.toLowerCase()) ||
      c.content.toLowerCase().includes(query.toLowerCase())
  );

  const activeText =
    selectedId === "changelog"
      ? docsData?.changelog || ""
      : chapters.find((c) => c.id === selectedId)?.content ||
        docsData?.chapters?.find((c) => c.id === selectedId)?.content ||
        "";

  const activeTitle =
    selectedId === "changelog"
      ? `Changelog (Stand ${docsData?.version || ""})`
      : docsData?.chapters?.find((c) => c.id === selectedId)?.title || "Dokumentation";

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-6xl h-[85vh] rounded-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <BookOpen className="w-5 h-5 text-sky-500" />
            <div>
              <h2 className="text-base font-bold">AutoCert Hilfe, Handbuch &amp; Changelog</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Direkt aus dem laufenden Server-Binary geladen ({docsData?.version || "lädt..."})
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-2 rounded-xl hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 flex min-h-0">
          {/* Sidebar */}
          <div className="w-72 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/60 p-4 flex flex-col gap-3 overflow-y-auto">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Dokumentation durchsuchen..."
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-800 text-xs"
              />
            </div>

            <button
              onClick={() => setSelectedId("changelog")}
              className={`w-full flex items-center gap-2 px-3 py-2 rounded-xl text-xs font-semibold text-left cursor-pointer transition ${
                selectedId === "changelog"
                  ? "bg-sky-600 text-white"
                  : "text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800"
              }`}
            >
              <History className="w-3.5 h-3.5 shrink-0" />
              <span>Changelog (Versionen)</span>
            </button>

            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 px-2 pt-2">
              Handbuch-Kapitel
            </div>
            <div className="space-y-1">
              {chapters.map((c) => (
                <button
                  key={c.id}
                  onClick={() => setSelectedId(c.id)}
                  className={`w-full px-3 py-2 rounded-xl text-xs text-left cursor-pointer transition ${
                    selectedId === c.id
                      ? "bg-sky-600 text-white font-semibold"
                      : "text-slate-700 dark:text-slate-300 hover:bg-slate-200/70 dark:hover:bg-slate-800"
                  }`}
                >
                  {c.title}
                </button>
              ))}
            </div>
          </div>

          {/* Content */}
          <div className="flex-1 p-6 overflow-y-auto">
            {error ? (
              <div className="p-4 rounded-xl bg-rose-500/15 text-rose-600 dark:text-rose-300 text-sm">
                Fehler beim Laden der Dokumentation: {error}
              </div>
            ) : !docsData ? (
              <p className="text-sm text-slate-500">Lade Dokumentation...</p>
            ) : (
              <div className="max-w-4xl space-y-4">
                <h3 className="text-lg font-bold border-b border-slate-200 dark:border-slate-800 pb-2">
                  {activeTitle}
                </h3>
                <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed text-slate-800 dark:text-slate-200">
                  {activeText}
                </pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
