import React from "react";
import { DIAGRAMS } from "./diagrams";
import { ANCHOR_LINE, idMaker, linkTarget } from "./outline";

/** Called for links inside the manual: chapter file (null = same chapter) and anchor. */
export type DocLinkHandler = (chapter: string | null, anchor: string | null) => void;

function renderInline(text: string, onLink: DocLinkHandler): React.ReactNode[] {
  // Order matters: code wins over emphasis, so `*.example.org` stays literal.
  const tokens = text.split(/(`[^`]+`|\*\*[^*]+\*\*|\*[^*\s`][^*`]*\*|\[[^\]]+\]\([^)]+\))/g);
  return tokens.map((tok, idx) => {
    if (tok.length > 4 && tok.startsWith("**") && tok.endsWith("**")) {
      return (
        <strong key={idx} className="font-semibold text-ink">
          {renderInline(tok.slice(2, -2), onLink)}
        </strong>
      );
    }
    if (tok.length > 2 && tok.startsWith("*") && tok.endsWith("*")) {
      return <em key={idx}>{renderInline(tok.slice(1, -1), onLink)}</em>;
    }
    if (tok.startsWith("`") && tok.endsWith("`")) {
      return (
        <code key={idx} className="px-1.5 py-0.5 mx-0.5 rounded bg-raised text-accent-ink font-mono text-[12px] break-words">
          {tok.slice(1, -1)}
        </code>
      );
    }
    const linkMatch = tok.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
    if (linkMatch) {
      const target = linkTarget(linkMatch[2]);
      const cls = "text-accent-ink underline decoration-sky-400/50 hover:decoration-current";
      if (target.kind === "external") {
        return (
          <a key={idx} href={target.href} target="_blank" rel="noopener noreferrer" className={cls}>
            {linkMatch[1]}
          </a>
        );
      }
      if (target.kind === "doc") {
        return (
          <a
            key={idx}
            href={`#${target.anchor ?? ""}`}
            onClick={(e) => {
              e.preventDefault();
              onLink(target.chapter, target.anchor);
            }}
            className={cls}
          >
            {linkMatch[1]}
          </a>
        );
      }
      return (
        <span key={idx} className="text-accent-ink">
          {linkMatch[1]}
        </span>
      );
    }
    return tok;
  });
}

const LIST_ITEM = /^(\s*)(-|\d+\.)\s+(.*)$/;

interface ListItem {
  indent: number;
  ordered: boolean;
  text: string;
}

/** A list of items with the same indentation; more deeply indented followers become a nested list. */
function MdList({ items, inline }: { items: ListItem[]; inline: (s: string) => React.ReactNode[] }) {
  const base = items[0].indent;
  const groups: { item: ListItem; children: ListItem[] }[] = [];
  for (const it of items) {
    if (it.indent > base && groups.length) groups[groups.length - 1].children.push(it);
    else groups.push({ item: it, children: [] });
  }
  const ordered = items[0].ordered;
  const ListTag = ordered ? "ol" : "ul";
  return (
    <ListTag className={`${ordered ? "list-decimal" : "list-disc"} pl-5 space-y-1 text-sm text-ink`}>
      {groups.map((g, gi) => (
        <li key={gi} className="leading-relaxed break-words">
          {inline(g.item.text)}
          {g.children.length > 0 && (
            <div className="mt-1">
              <MdList items={g.children} inline={inline} />
            </div>
          )}
        </li>
      ))}
    </ListTag>
  );
}

/** Renders the subset of Markdown the manual uses; heading ids match outline(). */
export function MarkdownView({ text, onLink }: { text: string; onLink: DocLinkHandler }) {
  const lines = text.replace(/\r\n/g, "\n").split("\n");
  const blocks: React.ReactNode[] = [];
  const nextId = idMaker();
  const inline = (s: string) => renderInline(s, onLink);
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Code block; "```diagram <name>" shows a diagram, its content is only the text fallback for GitHub.
    if (line.trim().startsWith("```")) {
      const info = line.trim().slice(3).trim();
      const Diagram = info.startsWith("diagram ") ? DIAGRAMS[info.slice(8).trim()] : undefined;
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      i++;
      if (Diagram) {
        blocks.push(<Diagram key={`diagram-${i}`} />);
        continue;
      }
      blocks.push(
        <pre key={`code-${i}`} className="p-3.5 rounded-xl bg-slate-950 text-emerald-300 text-xs font-mono overflow-x-auto border border-slate-800">
          {codeLines.join("\n")}
        </pre>,
      );
      continue;
    }

    // Explicit anchor for deep links: <a id="agent"></a>
    const anchor = ANCHOR_LINE.exec(line.trim());
    if (anchor) {
      blocks.push(<span key={`a-${i}`} id={anchor[1]} className="block scroll-mt-4" />);
      i++;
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
                    {inline(h)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {rows.map((row, ri) => (
                <tr key={ri} className="hover:bg-raised">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-3 py-2 text-ink">
                      {inline(cell)}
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
    const heading = /^(#{1,3}) (.+)$/.exec(line);
    if (heading) {
      const id = nextId(heading[2]);
      const content = inline(heading[2]);
      if (heading[1] === "#") {
        blocks.push(
          <h1 key={`h-${i}`} id={id} className="text-xl font-bold text-ink pt-1 scroll-mt-4">
            {content}
          </h1>,
        );
      } else if (heading[1] === "##") {
        blocks.push(
          <h2 key={`h-${i}`} id={id} className="text-base font-bold text-accent-ink pt-4 pb-1 border-b border-line scroll-mt-4">
            {content}
          </h2>,
        );
      } else {
        blocks.push(
          <h3 key={`h-${i}`} id={id} className="text-sm font-bold text-ink pt-2 scroll-mt-4">
            {content}
          </h3>,
        );
      }
      i++;
      continue;
    }

    // Horizontal rule
    if (line.trim() === "---") {
      blocks.push(<hr key={`hr-${i}`} className="border-line my-2" />);
      i++;
      continue;
    }

    // Blockquote / note
    if (line.trim().startsWith("> ")) {
      blocks.push(
        <div key={`bq-${i}`} className="p-3 rounded-xl bg-warn/5 border-l-4 border-warn/40 text-xs text-ink">
          {inline(line.trim().slice(2))}
        </div>,
      );
      i++;
      continue;
    }

    // Lists; deeper indentation nests under the previous item.
    if (LIST_ITEM.test(line)) {
      const items: ListItem[] = [];
      while (i < lines.length && LIST_ITEM.test(lines[i])) {
        const m = LIST_ITEM.exec(lines[i])!;
        items.push({ indent: m[1].length, ordered: /\d/.test(m[2]), text: m[3] });
        i++;
      }
      blocks.push(<MdList key={`list-${i}`} items={items} inline={inline} />);
      continue;
    }

    if (line.trim() === "") {
      i++;
      continue;
    }

    blocks.push(
      <p key={`p-${i}`} className="text-sm leading-relaxed text-ink break-words">
        {inline(line)}
      </p>,
    );
    i++;
  }

  return <div className="space-y-3">{blocks}</div>;
}
