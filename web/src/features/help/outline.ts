// Pure helpers for the manual viewer: heading ids, the section outline of a chapter and link targets.

export interface OutlineEntry {
  level: 2 | 3;
  text: string;
  id: string;
  /** Raw Markdown from the heading to the next heading (for the search). */
  body: string;
}

/** Inline Markdown reduced to plain text: `code`, **bold** and [label](url) keep only their text. */
export function plainText(md: string): string {
  return md
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .trim();
}

/** Heading id: lower case, letters and digits of any script, words joined by "-". */
export function slugify(text: string): string {
  return plainText(text)
    .toLowerCase()
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .replace(/[^\p{L}\p{N}]+/gu, "-")
    .replace(/^-+|-+$/g, "");
}

/** Assigns unique ids in document order; repeated headings get "-2", "-3" … */
export function idMaker(): (text: string) => string {
  const seen = new Map<string, number>();
  return (text) => {
    const base = slugify(text) || "section";
    const n = (seen.get(base) ?? 0) + 1;
    seen.set(base, n);
    return n === 1 ? base : `${base}-${n}`;
  };
}

/** Explicit, language-independent anchor line: <a id="agent"></a> */
export const ANCHOR_LINE = /^<a id="([a-z0-9-]+)"><\/a>$/;

/** "## " and "### " headings outside code fences, with the ids the viewer gives them. */
export function outline(markdown: string): OutlineEntry[] {
  const nextId = idMaker();
  const out: OutlineEntry[] = [];
  let current: OutlineEntry | null = null;
  let fence = false;
  for (const line of markdown.replace(/\r\n/g, "\n").split("\n")) {
    if (line.trim().startsWith("```")) fence = !fence;
    const m = fence ? null : /^(#{1,3}) (.+)$/.exec(line);
    if (!m) {
      if (current) current.body += `${line}\n`;
      continue;
    }
    const id = nextId(m[2]); // h1 takes part so ids match the rendered document
    current = m[1].length > 1 ? { level: m[1].length as 2 | 3, text: plainText(m[2]), id, body: "" } : null;
    if (current) out.push(current);
  }
  return out;
}

export type LinkTarget =
  | { kind: "external"; href: string }
  | { kind: "doc"; chapter: string | null; anchor: string | null }
  | { kind: "none" };

/**
 * Classifies a Markdown link: http(s) opens outside, "./05-x.md#a" or "#a" stays in the viewer,
 * everything else (javascript:, data:, relative repo paths) is rendered as plain text.
 */
export function linkTarget(href: string): LinkTarget {
  const h = href.trim();
  if (/^https?:\/\//i.test(h)) return { kind: "external", href: h };
  const m = /^(?:\.\/)?([a-z0-9-]+\.md)?(?:#([a-z0-9\p{L}-]+))?$/u.exec(h);
  if (m && (m[1] || m[2])) return { kind: "doc", chapter: m[1] ?? null, anchor: m[2] ?? null };
  return { kind: "none" };
}

/** Splits a help target such as "05-x.md#agent" into chapter and anchor. */
export function splitTarget(target: string): { chapter: string; anchor: string | null } {
  const i = target.indexOf("#");
  return i < 0 ? { chapter: target, anchor: null } : { chapter: target.slice(0, i), anchor: target.slice(i + 1) || null };
}
