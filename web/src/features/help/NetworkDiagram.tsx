import { useI18n, type MessageKey } from "../../i18n";

// Netzwerkkarte für das Handbuch (Kapitel 1): Zonen über und unter einer zentralen Firewall,
// Pfeile zeigen, wer die Verbindung aufbaut. Wird im Markdown über den Code-Fence "diagram network" eingebunden.

type Tone = "slate" | "amber" | "emerald" | "indigo" | "sky" | "orange" | "violet" | "teal";
type Flow = "push" | "agent" | "acme" | "plain" | "vpn";

const TONES: Record<Tone, { zone: string; title: string }> = {
  slate: { zone: "fill-slate-100 stroke-slate-300 dark:fill-slate-800/60 dark:stroke-slate-600", title: "fill-slate-700 dark:fill-slate-200" },
  amber: { zone: "fill-amber-50 stroke-amber-300 dark:fill-amber-950/40 dark:stroke-amber-800", title: "fill-amber-800 dark:fill-amber-300" },
  emerald: { zone: "fill-emerald-50 stroke-emerald-300 dark:fill-emerald-950/40 dark:stroke-emerald-800", title: "fill-emerald-800 dark:fill-emerald-300" },
  indigo: { zone: "fill-indigo-50 stroke-indigo-300 dark:fill-indigo-950/40 dark:stroke-indigo-800", title: "fill-indigo-800 dark:fill-indigo-300" },
  sky: { zone: "fill-sky-100 stroke-sky-400 dark:fill-sky-950/60 dark:stroke-sky-600", title: "fill-sky-800 dark:fill-sky-300" },
  orange: { zone: "fill-orange-50 stroke-orange-300 dark:fill-orange-950/40 dark:stroke-orange-800", title: "fill-orange-800 dark:fill-orange-300" },
  violet: { zone: "fill-violet-50 stroke-violet-300 dark:fill-violet-950/40 dark:stroke-violet-800", title: "fill-violet-800 dark:fill-violet-300" },
  teal: { zone: "fill-teal-50 stroke-teal-300 dark:fill-teal-950/40 dark:stroke-teal-800", title: "fill-teal-800 dark:fill-teal-300" },
};

const FLOWS: Record<Flow, { line: string; head: string; dash?: string }> = {
  push: { line: "stroke-sky-500", head: "fill-sky-500" },
  agent: { line: "stroke-emerald-500", head: "fill-emerald-500", dash: "7 5" },
  acme: { line: "stroke-violet-500", head: "fill-violet-500", dash: "2 5" },
  plain: { line: "stroke-slate-500 dark:stroke-slate-400", head: "fill-slate-500 dark:fill-slate-400" },
  vpn: { line: "stroke-amber-500", head: "fill-amber-500" },
};

interface NodeDef {
  title: MessageKey;
  sub: MessageKey;
}

interface ZoneDef {
  title: MessageKey;
  tone: Tone;
  nodes: NodeDef[];
  note: MessageKey;
  flow: Flow;
  label: MessageKey;
  /** Pfeilrichtung relativ zur Firewall: "toFw" = Verbindung geht von der Zone aus, "fromFw" = in die Zone hinein. */
  dir: "toFw" | "fromFw" | "both";
  /** Gestrichelter Pfeil zwischen erstem und zweitem Knoten (Agent verteilt lokal). */
  innerFlow?: Flow;
}

const TOP: ZoneDef[] = [
  {
    title: "help.dgZoneInternet",
    tone: "slate",
    nodes: [
      { title: "help.dgAcmeCa", sub: "help.dgAcmeCaSub" },
      { title: "help.dgDnsApi", sub: "help.dgDnsApiSub" },
    ],
    note: "help.dgNoteInternet",
    flow: "plain",
    label: "help.dgLblInternet",
    dir: "fromFw",
  },
  {
    title: "help.dgZoneBranch",
    tone: "amber",
    nodes: [
      { title: "help.dgBranchAppliances", sub: "help.dgBranchAppliancesSub" },
      { title: "help.dgBranchServers", sub: "help.dgBranchServersSub" },
    ],
    note: "help.dgNoteBranch",
    flow: "vpn",
    label: "help.dgLblVpn",
    dir: "both",
  },
  {
    title: "help.dgZoneRemote",
    tone: "emerald",
    nodes: [
      { title: "help.dgAgent", sub: "help.dgAgentSub" },
      { title: "help.dgRemoteTargets", sub: "help.dgRemoteTargetsSub" },
    ],
    note: "help.dgNoteRemote",
    flow: "agent",
    label: "help.dgLblAgent",
    dir: "toFw",
    innerFlow: "agent",
  },
  {
    title: "help.dgZoneMgmt",
    tone: "indigo",
    nodes: [{ title: "help.dgAdmin", sub: "help.dgAdminSub" }],
    note: "help.dgNoteMgmt",
    flow: "plain",
    label: "help.dgLblAdmin",
    dir: "toFw",
  },
];

const BOTTOM: ZoneDef[] = [
  {
    title: "help.dgZoneServer",
    tone: "sky",
    nodes: [
      { title: "help.dgAutocert", sub: "help.dgAutocertSub" },
      { title: "help.dgPorts", sub: "help.dgPortsSub" },
    ],
    note: "help.dgNoteServer",
    flow: "plain",
    label: "help.dgLblServer",
    dir: "both",
  },
  {
    title: "help.dgZoneAppliances",
    tone: "orange",
    nodes: [{ title: "help.dgAppliances", sub: "help.dgAppliancesSub" }],
    note: "help.dgNoteAppliances",
    flow: "push",
    label: "help.dgLblPush",
    dir: "fromFw",
  },
  {
    title: "help.dgZoneWindows",
    tone: "violet",
    nodes: [{ title: "help.dgWindows", sub: "help.dgWindowsSub" }],
    note: "help.dgNoteWindows",
    flow: "agent",
    label: "help.dgLblAgent",
    dir: "toFw",
  },
  {
    title: "help.dgZoneNas",
    tone: "teal",
    nodes: [{ title: "help.dgNas", sub: "help.dgNasSub" }],
    note: "help.dgNoteNas",
    flow: "acme",
    label: "help.dgLblAcme",
    dir: "toFw",
  },
];

const LEGEND: { flow: Flow; label: MessageKey }[] = [
  { flow: "push", label: "help.dgLegendPush" },
  { flow: "agent", label: "help.dgLegendAgent" },
  { flow: "acme", label: "help.dgLegendAcme" },
  { flow: "plain", label: "help.dgLegendOther" },
];

const W = 1000;
const ZONE_W = 232;
const ZONE_H = 230;
const ZONE_X = [20, 264, 508, 752];
const TOP_Y = 20;
const BAR_Y = 300;
const BAR_H = 44;
const BOTTOM_Y = BAR_Y + BAR_H + 50;
const LEGEND_Y = BOTTOM_Y + ZONE_H + 36;
const H = LEGEND_Y + 30;

const textMain = "fill-slate-800 dark:fill-slate-100";
const textSub = "fill-slate-500 dark:fill-slate-400";

function Head({ x, y, up, cls }: { x: number; y: number; up: boolean; cls: string }) {
  const d = up ? `${x},${y} ${x - 6},${y + 10} ${x + 6},${y + 10}` : `${x},${y} ${x - 6},${y - 10} ${x + 6},${y - 10}`;
  return <polygon points={d} className={cls} />;
}

/** Senkrechte Verbindung mit Pfeilspitze(n). up = Spitze am oberen Ende. */
function Connector({ x, y1, y2, flow, up, down }: { x: number; y1: number; y2: number; flow: Flow; up: boolean; down: boolean }) {
  const f = FLOWS[flow];
  return (
    <g>
      <line
        x1={x}
        y1={y1 + (up ? 9 : 0)}
        x2={x}
        y2={y2 - (down ? 9 : 0)}
        className={f.line}
        strokeWidth={2.5}
        strokeDasharray={f.dash}
        strokeLinecap="round"
      />
      {up && <Head x={x} y={y1} up cls={f.head} />}
      {down && <Head x={x} y={y2} up={false} cls={f.head} />}
    </g>
  );
}

function Pill({ x, y, text, flow }: { x: number; y: number; text: string; flow: Flow }) {
  const w = text.length * 6.8 + 16;
  return (
    <g>
      <rect x={x} y={y - 11} width={w} height={22} rx={11} strokeWidth={1.5} className={`fill-white dark:fill-slate-900 ${FLOWS[flow].line}`} />
      <text x={x + w / 2} y={y + 4} textAnchor="middle" fontSize={12} fontWeight={600} className={textMain}>
        {text}
      </text>
    </g>
  );
}

function Zone({ def, x, y, top }: { def: ZoneDef; x: number; y: number; top: boolean }) {
  const { t } = useI18n();
  const tone = TONES[def.tone];
  const cx = x + ZONE_W / 2;
  // Verbindung zur Firewall: oben liegende Zonen von ihrer Unterkante zur Firewall, untere umgekehrt.
  const y1 = top ? y + ZONE_H : BAR_Y + BAR_H;
  const y2 = top ? BAR_Y : y;
  // "toFw" heisst: die Zone baut die Verbindung auf, der Pfeil zeigt zur Firewall.
  const pointsUp = def.dir === "both" || (top ? def.dir === "fromFw" : def.dir === "toFw");
  const pointsDown = def.dir === "both" || (top ? def.dir === "toFw" : def.dir === "fromFw");
  return (
    <g>
      <rect x={x} y={y} width={ZONE_W} height={ZONE_H} rx={14} strokeWidth={1.5} className={tone.zone} />
      <text x={x + 16} y={y + 28} fontSize={14} fontWeight={700} className={tone.title}>
        {t(def.title)}
      </text>
      {def.nodes.map((n, i) => {
        const ny = y + 44 + i * 66;
        return (
          <g key={n.title}>
            <rect
              x={x + 14}
              y={ny}
              width={ZONE_W - 28}
              height={52}
              rx={10}
              strokeWidth={1}
              className="fill-white stroke-slate-300 dark:fill-slate-900 dark:stroke-slate-700"
            />
            <text x={x + 26} y={ny + 22} fontSize={13} fontWeight={600} className={textMain}>
              {t(n.title)}
            </text>
            <text x={x + 26} y={ny + 40} fontSize={11} className={textSub}>
              {t(n.sub)}
            </text>
          </g>
        );
      })}
      {def.innerFlow && def.nodes.length > 1 && <Connector x={cx} y1={y + 96} y2={y + 110} flow={def.innerFlow} up={false} down />}
      <text x={x + 16} y={y + ZONE_H - 16} fontSize={11} fontStyle="italic" className={textSub}>
        {t(def.note)}
      </text>
      <Connector x={cx} y1={y1} y2={y2} flow={def.flow} up={pointsUp} down={pointsDown} />
      <Pill x={cx + 12} y={(y1 + y2) / 2} text={t(def.label)} flow={def.flow} />
    </g>
  );
}

export function NetworkDiagram() {
  const { t } = useI18n();
  return (
    <figure className="overflow-x-auto rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 p-3">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={t("help.dgAria")} className="w-full h-auto min-w-[760px]" fontFamily="inherit">
        <title>{t("help.dgAria")}</title>
        {TOP.map((z, i) => (
          <Zone key={z.title} def={z} x={ZONE_X[i]} y={TOP_Y} top />
        ))}
        {/* Firewall als Mauer: Grundfläche plus Fugen */}
        <rect x={20} y={BAR_Y} width={W - 40} height={BAR_H} rx={8} className="fill-rose-100 stroke-rose-400 dark:fill-rose-950/60 dark:stroke-rose-700" strokeWidth={1.5} />
        <line x1={20} y1={BAR_Y + BAR_H / 2} x2={W - 20} y2={BAR_Y + BAR_H / 2} className="stroke-rose-300 dark:stroke-rose-800" strokeWidth={1} />
        {Array.from({ length: 24 }, (_, i) => {
          const bx = 40 + i * 40;
          return (
            <g key={bx} className="stroke-rose-300 dark:stroke-rose-800" strokeWidth={1}>
              <line x1={bx} y1={BAR_Y} x2={bx} y2={BAR_Y + BAR_H / 2} />
              <line x1={bx + 20} y1={BAR_Y + BAR_H / 2} x2={bx + 20} y2={BAR_Y + BAR_H} />
            </g>
          );
        })}
        <rect x={W / 2 - 190} y={BAR_Y + 9} width={380} height={26} rx={13} className="fill-rose-600 dark:fill-rose-700" />
        <text x={W / 2} y={BAR_Y + 27} textAnchor="middle" fontSize={13} fontWeight={700} className="fill-white">
          {t("help.dgFirewall")}
        </text>
        {BOTTOM.map((z, i) => (
          <Zone key={z.title} def={z} x={ZONE_X[i]} y={BOTTOM_Y} top={false} />
        ))}
        {LEGEND.map((l, i) => {
          const lx = 20 + i * 245;
          const f = FLOWS[l.flow];
          return (
            <g key={l.flow}>
              <line x1={lx} y1={LEGEND_Y} x2={lx + 34} y2={LEGEND_Y} className={f.line} strokeWidth={2.5} strokeDasharray={f.dash} strokeLinecap="round" />
              <polygon points={`${lx + 42},${LEGEND_Y} ${lx + 32},${LEGEND_Y - 6} ${lx + 32},${LEGEND_Y + 6}`} className={f.head} />
              <text x={lx + 52} y={LEGEND_Y + 4} fontSize={12} className={textMain}>
                {t(l.label)}
              </text>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}
