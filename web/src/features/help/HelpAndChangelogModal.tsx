import React, { useEffect, useState } from "react";
import { BookOpen, History, Search, X } from "lucide-react";
import { DocChapter, SystemDocsResponse, apiRequest, asArray } from "../../api";
import { useI18n } from "../../i18n";
import { NetworkDiagram } from "./NetworkDiagram";

interface Props {
  open: boolean;
  /** Show this chapter (file name) or "changelog" directly when opening. */
  initialChapter?: string;
  onClose: () => void;
}

function renderInline(text: string): React.ReactNode[] {
  const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g);
  return tokens.map((tok, idx) => {
    if (tok.startsWith("**") && tok.endsWith("**")) {
      return (
        <strong key={idx} className="font-semibold text-ink">
          {tok.slice(2, -2)}
        </strong>
      );
    }
    if (tok.startsWith("`") && tok.endsWith("`")) {
      return (
        <code
          key={idx}
          className="px-1.5 py-0.5 mx-0.5 rounded bg-raised text-accent-ink font-mono text-[12px]"
        >
          {tok.slice(1, -1)}
        </code>
      );
    }
    const linkMatch = tok.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
    if (linkMatch) {
      return (
        <span key={idx} className="text-accent-ink underline decoration-sky-400/50">
          {linkMatch[1]}
        </span>
      );
    }
    return tok;
  });
}

function MarkdownView({ text }: { text: string }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Code block
    if (line.trim().startsWith("```")) {
      // "```diagram network" shows the network map; the content of the block is only the text fallback for GitHub.
      const isNetworkDiagram = line.trim().slice(3).trim() === "diagram network";
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      i++;
      if (isNetworkDiagram) {
        blocks.push(<NetworkDiagram key={`diagram-${i}`} />);
        continue;
      }
      blocks.push(
        <pre
          key={`code-${i}`}
          className="p-3.5 rounded-xl bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto border border-slate-800"
        >
          {codeLines.join("\n")}
        </pre>,
      );
      continue;
    }

    // Markdown table
    if (line.trim().startsWith("|") && i + 1 < lines.length && lines[i + 1].includes("---")) {
      const parseRow = (r: string) =>
        r
          .trim()
          .replace(/^\|/, "")
          .replace(/\|$/, "")
          .split("|")
          .map((c) => c.trim());
      const headers = parseRow(line);
      i += 2; // skip header & separator
      const rows: string[][] = [];
      while (i < lines.length && lines[i].trim().startsWith("|")) {
        rows.push(parseRow(lines[i]));
        i++;
      }
      blocks.push(
        <div key={`tbl-${i}`} className="overflow-x-auto rounded-xl border border-line">
          <table className="w-full text-xs">
            <thead className="bg-inset text-left">
              <tr>
                {headers.map((h, hi) => (
                  <th key={hi} className="px-3 py-2 font-semibold text-ink">
                    {renderInline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {rows.map((row, ri) => (
                <tr key={ri} className="hover:bg-raised">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-3 py-2 text-ink">
                      {renderInline(cell)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Headings
    if (line.startsWith("# ")) {
      blocks.push(
        <h1 key={`h1-${i}`} className="text-xl font-bold text-ink pt-1">
          {renderInline(line.slice(2))}
        </h1>,
      );
      i++;
      continue;
    }
    if (line.startsWith("## ")) {
      blocks.push(
        <h2
          key={`h2-${i}`}
          className="text-base font-bold text-accent-ink pt-4 pb-1 border-b border-line"
        >
          {renderInline(line.slice(3))}
        </h2>,
      );
      i++;
      continue;
    }
    if (line.startsWith("### ")) {
      blocks.push(
        <h3 key={`h3-${i}`} className="text-sm font-bold text-ink pt-2">
          {renderInline(line.slice(4))}
        </h3>,
      );
      i++;
      continue;
    }

    // Horizontal rule
    if (line.trim() === "---") {
      blocks.push(<hr key={`hr-${i}`} className="border-line my-2" />);
      i++;
      continue;
    }

    // Blockquote / Note
    if (line.trim().startsWith("> ")) {
      blocks.push(
        <div
          key={`bq-${i}`}
          className="p-3 rounded-xl bg-amber-500/5 border-l-4 border-amber-500 text-xs text-ink"
        >
          {renderInline(line.trim().slice(2))}
        </div>,
      );
      i++;
      continue;
    }

    // Bullet list
    if (line.trim().startsWith("- ") || /^\s*\d+\.\s/.test(line)) {
      const listItems: string[] = [];
      const ordered = /^\s*\d+\.\s/.test(line);
      while (i < lines.length && (lines[i].trim().startsWith("- ") || /^\s*\d+\.\s/.test(lines[i]))) {
        listItems.push(lines[i].trim().replace(/^(-\s+|\d+\.\s+)/, ""));
        i++;
      }
      const ListTag = ordered ? "ol" : "ul";
      blocks.push(
        <ListTag
          key={`list-${i}`}
          className={`${ordered ? "list-decimal" : "list-disc"} pl-5 space-y-1 text-sm text-ink`}
        >
          {listItems.map((item, li) => (
            <li key={li} className="leading-relaxed">
              {renderInline(item)}
            </li>
          ))}
        </ListTag>,
      );
      continue;
    }

    // Empty line
    if (line.trim() === "") {
      i++;
      continue;
    }

    // Paragraph
    blocks.push(
      <p key={`p-${i}`} className="text-sm leading-relaxed text-ink">
        {renderInline(line)}
      </p>,
    );
    i++;
  }

  return <div className="space-y-3">{blocks}</div>;
}

export function HelpAndChangelogModal({ open, initialChapter, onClose }: Props) {
  const { t, lang } = useI18n();
  const [docsData, setDocsData] = useState<SystemDocsResponse | null>(null);
  const [selectedId, setSelectedId] = useState<string>("changelog");
  const [query, setQuery] = useState("");
  const [error, setError] = useState("");
  useEffect(() => {
    if (open && initialChapter) {
      setSelectedId(initialChapter);
      setQuery("");
    }
  }, [open, initialChapter]);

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

  if (!open) return null;

  const chapters: DocChapter[] = asArray(docsData?.chapters).filter(
    (c) =>
      !query.trim() ||
      c.title.toLowerCase().includes(query.toLowerCase()) ||
      c.content.toLowerCase().includes(query.toLowerCase()),
  );

  const activeText =
    selectedId === "changelog"
      ? docsData?.changelog || ""
      : chapters.find((c) => c.id === selectedId)?.content ||
        docsData?.chapters?.find((c) => c.id === selectedId)?.content ||
        "";

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="help-modal-title"
      className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-4"
    >
      <div className="w-full max-w-6xl h-[85vh] rounded-xl bg-surface border border-line shadow-2xl flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-line flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <BookOpen className="w-5 h-5 text-accent-ink" aria-hidden="true" />
            <div>
              <h2 id="help-modal-title" className="text-base font-bold">
                {t("help.autocertHelpManualChangelog")}
              </h2>
              <p className="text-xs text-ink-muted">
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

        {/* Body */}
        <div className="flex-1 flex min-h-0">
          {/* Sidebar */}
          <div className="w-72 shrink-0 border-r border-line bg-canvas p-4 flex flex-col gap-3 overflow-y-auto">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-ink-faint absolute left-3 top-2.5" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("help.searchDocumentation")}
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-surface border border-line-strong text-xs"
              />
            </div>

            <button
              type="button"
              onClick={() => setSelectedId("changelog")}
              className={`w-full flex items-center gap-2 px-3 py-2 rounded-xl text-xs font-semibold text-left cursor-pointer transition ${
                selectedId === "changelog"
                  ? "bg-accent text-white"
                  : "text-ink hover:bg-raised"
              }`}
            >
              <History className="w-3.5 h-3.5 shrink-0" />
              <span>{t("help.changelogReleases")}</span>
            </button>

            <div className="text-[11px] font-semibold uppercase tracking-wider text-ink-faint px-2 pt-2">
              {t("help.manualChapters")}
            </div>
            <div className="space-y-1">
              {chapters.map((c) => (
                <button
                  type="button"
                  key={c.id}
                  onClick={() => setSelectedId(c.id)}
                  className={`w-full px-3 py-2 rounded-xl text-xs text-left cursor-pointer transition ${
                    selectedId === c.id
                      ? "bg-accent text-white font-semibold"
                      : "text-ink hover:bg-raised"
                  }`}
                >
                  {c.title}
                </button>
              ))}
            </div>
          </div>

          {/* Content */}
          <div className="flex-1 min-w-0 p-6 overflow-y-auto">
            {error ? (
              <div className="p-4 rounded-xl bg-rose-500/15 text-rose-600 dark:text-rose-300 text-sm">
                {t("help.failedLoadDocumentation")} {error}
              </div>
            ) : !docsData ? (
              <p className="text-sm text-ink-faint">{t("help.loadingDocumentation")}</p>
            ) : (
              <div className="max-w-4xl">
                <MarkdownView text={activeText} />
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
