import type { ReactNode } from "react";
import { useI18n, type MessageKey } from "../../i18n";

// Shared look of the manual diagrams (network map, box and sequence diagrams): zone tones, connection styles
// and the frame. Raw palette colours are allowed here (SVG fill/stroke, see .interface-design/system.md).

export type Tone = "slate" | "amber" | "emerald" | "indigo" | "sky" | "orange" | "violet" | "teal" | "rose";
export type Flow = "push" | "agent" | "acme" | "plain" | "vpn";

export const TONES: Record<Tone, { zone: string; title: string }> = {
  slate: { zone: "fill-slate-100 stroke-slate-300 dark:fill-slate-800/60 dark:stroke-slate-600", title: "fill-slate-700 dark:fill-slate-200" },
  amber: { zone: "fill-amber-50 stroke-amber-300 dark:fill-amber-950/40 dark:stroke-amber-800", title: "fill-amber-800 dark:fill-amber-300" },
  emerald: { zone: "fill-emerald-50 stroke-emerald-300 dark:fill-emerald-950/40 dark:stroke-emerald-800", title: "fill-emerald-800 dark:fill-emerald-300" },
  indigo: { zone: "fill-indigo-50 stroke-indigo-300 dark:fill-indigo-950/40 dark:stroke-indigo-800", title: "fill-indigo-800 dark:fill-indigo-300" },
  sky: { zone: "fill-sky-100 stroke-sky-400 dark:fill-sky-950/60 dark:stroke-sky-600", title: "fill-sky-800 dark:fill-sky-300" },
  orange: { zone: "fill-orange-50 stroke-orange-300 dark:fill-orange-950/40 dark:stroke-orange-800", title: "fill-orange-800 dark:fill-orange-300" },
  violet: { zone: "fill-violet-50 stroke-violet-300 dark:fill-violet-950/40 dark:stroke-violet-800", title: "fill-violet-800 dark:fill-violet-300" },
  teal: { zone: "fill-teal-50 stroke-teal-300 dark:fill-teal-950/40 dark:stroke-teal-800", title: "fill-teal-800 dark:fill-teal-300" },
  rose: { zone: "fill-rose-50 stroke-rose-300 dark:fill-rose-950/40 dark:stroke-rose-800", title: "fill-rose-800 dark:fill-rose-300" },
};

export const FLOWS: Record<Flow, { line: string; head: string; dash?: string }> = {
  push: { line: "stroke-sky-500", head: "fill-sky-500" },
  agent: { line: "stroke-emerald-500", head: "fill-emerald-500", dash: "7 5" },
  acme: { line: "stroke-violet-500", head: "fill-violet-500", dash: "2 5" },
  plain: { line: "stroke-slate-500 dark:stroke-slate-400", head: "fill-slate-500 dark:fill-slate-400" },
  vpn: { line: "stroke-amber-500", head: "fill-amber-500" },
};

export const textMain = "fill-slate-800 dark:fill-slate-100";
export const textSub = "fill-slate-500 dark:fill-slate-400";
export const nodeBox = "fill-white stroke-slate-300 dark:fill-slate-900 dark:stroke-slate-700";

/** Rough text width for SVG layout (no measuring in the DOM). */
export const textWidth = (text: string, fontSize: number) => text.length * fontSize * 0.56;

/** Line from (x1,y1) to (x2,y2) with an arrowhead at the end (and at the start when both). */
export function Arrow({ x1, y1, x2, y2, flow, both = false }: { x1: number; y1: number; x2: number; y2: number; flow: Flow; both?: boolean }) {
  const f = FLOWS[flow];
  const len = Math.hypot(x2 - x1, y2 - y1) || 1;
  const ux = (x2 - x1) / len;
  const uy = (y2 - y1) / len;
  const head = (x: number, y: number, dx: number, dy: number) =>
    `${x},${y} ${x - dx * 10 - dy * 6},${y - dy * 10 + dx * 6} ${x - dx * 10 + dy * 6},${y - dy * 10 - dx * 6}`;
  return (
    <g>
      <line
        x1={x1 + (both ? ux * 9 : 0)}
        y1={y1 + (both ? uy * 9 : 0)}
        x2={x2 - ux * 9}
        y2={y2 - uy * 9}
        className={f.line}
        strokeWidth={2.5}
        strokeDasharray={f.dash}
        strokeLinecap="round"
      />
      <polygon points={head(x2, y2, ux, uy)} className={f.head} />
      {both && <polygon points={head(x1, y1, -ux, -uy)} className={f.head} />}
    </g>
  );
}

/** Rounded label on a connection, centred on (cx, cy). */
export function Pill({ cx, cy, text, flow }: { cx: number; cy: number; text: string; flow: Flow }) {
  const w = textWidth(text, 12) + 18;
  return (
    <g>
      <rect x={cx - w / 2} y={cy - 11} width={w} height={22} rx={11} strokeWidth={1.5} className={`fill-white dark:fill-slate-900 ${FLOWS[flow].line}`} />
      <text x={cx} y={cy + 4} textAnchor="middle" fontSize={12} fontWeight={600} className={textMain}>
        {text}
      </text>
    </g>
  );
}

/** Scrollable frame with an accessible SVG; narrow screens scroll the figure, never the page. */
export function DiagramFrame({ aria, width, height, minWidth, children }: { aria: MessageKey; width: number; height: number; minWidth: number; children: ReactNode }) {
  const { t } = useI18n();
  return (
    <figure className="overflow-x-auto rounded-xl border border-line bg-inset p-3">
      <svg
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={t(aria)}
        className="w-full h-auto"
        style={{ minWidth }}
        fontFamily="inherit"
      >
        <title>{t(aria)}</title>
        {children}
      </svg>
    </figure>
  );
}
