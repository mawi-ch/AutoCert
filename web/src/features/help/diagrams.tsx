import type { ComponentType } from "react";
import { useI18n, type MessageKey } from "../../i18n";
import { Arrow, DiagramFrame, nodeBox, Pill, TONES, textMain, textSub, textWidth, type Flow, type Tone } from "./diagramParts";
import { NetworkDiagram } from "./NetworkDiagram";

// Diagrams of the manual, embedded in Markdown as a code fence "```diagram <name>"; the fence content is the text
// fallback for GitHub. Two layouts cover them: boxes with arrows, and a sequence of messages between actors.

// --- Boxes with arrows ---

interface BoxNode {
  id: string;
  x: number;
  y: number;
  w: number;
  h?: number;
  title: MessageKey;
  sub?: MessageKey;
  tone?: Tone;
}

interface BoxEdge {
  from: string;
  to: string;
  flow: Flow;
  label?: MessageKey;
  both?: boolean;
}

interface BoxGroup {
  x: number;
  y: number;
  w: number;
  h: number;
  title: MessageKey;
  tone: Tone;
}

interface BoxDef {
  aria: MessageKey;
  width: number;
  height: number;
  minWidth: number;
  groups?: BoxGroup[];
  nodes: BoxNode[];
  edges: BoxEdge[];
}

const NODE_H = 56;

/** Point where the ray from the box centre towards (tx, ty) leaves the box. */
function border(n: BoxNode, tx: number, ty: number) {
  const h = n.h ?? NODE_H;
  const cx = n.x + n.w / 2;
  const cy = n.y + h / 2;
  const dx = tx - cx;
  const dy = ty - cy;
  const s = Math.min(dx ? n.w / 2 / Math.abs(dx) : Infinity, dy ? h / 2 / Math.abs(dy) : Infinity);
  return { x: cx + dx * s, y: cy + dy * s };
}

function BoxDiagram({ def }: { def: BoxDef }) {
  const { t } = useI18n();
  const byId = new Map(def.nodes.map((n) => [n.id, n]));
  const centre = (n: BoxNode) => ({ x: n.x + n.w / 2, y: n.y + (n.h ?? NODE_H) / 2 });
  return (
    <DiagramFrame aria={def.aria} width={def.width} height={def.height} minWidth={def.minWidth}>
      {def.groups?.map((g) => (
        <g key={g.title}>
          <rect x={g.x} y={g.y} width={g.w} height={g.h} rx={14} strokeWidth={1.5} className={TONES[g.tone].zone} />
          <text x={g.x + 16} y={g.y + 24} fontSize={13} fontWeight={700} className={TONES[g.tone].title}>
            {t(g.title)}
          </text>
        </g>
      ))}
      {def.edges.map((e) => {
        const a = byId.get(e.from)!;
        const b = byId.get(e.to)!;
        const p = border(a, centre(b).x, centre(b).y);
        const q = border(b, centre(a).x, centre(a).y);
        return <Arrow key={`${e.from}-${e.to}`} x1={p.x} y1={p.y} x2={q.x} y2={q.y} flow={e.flow} both={e.both} />;
      })}
      {def.nodes.map((n) => {
        const h = n.h ?? NODE_H;
        const tone = n.tone ? TONES[n.tone] : null;
        return (
          <g key={n.id}>
            <rect x={n.x} y={n.y} width={n.w} height={h} rx={10} strokeWidth={tone ? 1.5 : 1} className={tone ? tone.zone : nodeBox} />
            <text x={n.x + n.w / 2} y={n.y + (n.sub ? h / 2 - 3 : h / 2 + 5)} textAnchor="middle" fontSize={13} fontWeight={600} className={tone ? tone.title : textMain}>
              {t(n.title)}
            </text>
            {n.sub && (
              <text x={n.x + n.w / 2} y={n.y + h / 2 + 15} textAnchor="middle" fontSize={11} className={textSub}>
                {t(n.sub)}
              </text>
            )}
          </g>
        );
      })}
      {/* Labels last so they sit on top of lines and boxes. */}
      {def.edges.map((e) => {
        if (!e.label) return null;
        const a = centre(byId.get(e.from)!);
        const b = centre(byId.get(e.to)!);
        return <Pill key={`l-${e.from}-${e.to}`} cx={(a.x + b.x) / 2} cy={(a.y + b.y) / 2} text={t(e.label)} flow={e.flow} />;
      })}
    </DiagramFrame>
  );
}

// --- Sequence of messages ---

interface SeqActor {
  title: MessageKey;
  sub?: MessageKey;
  tone: Tone;
}

type SeqStep = { from: number; to: number; label: MessageKey; flow: Flow } | { at: number; note: MessageKey };

interface SeqDef {
  aria: MessageKey;
  actors: SeqActor[];
  steps: SeqStep[];
}

const COL_W = 210;
const HEAD_H = 54;
const ROW_H = 46;

function SequenceDiagram({ def }: { def: SeqDef }) {
  const { t } = useI18n();
  const width = Math.max(840, def.actors.length * COL_W);
  const col = width / def.actors.length;
  const cx = (i: number) => col * (i + 0.5);
  const top = 12 + HEAD_H + 28;
  const height = top + def.steps.length * ROW_H + 8;
  let n = 0;
  return (
    <DiagramFrame aria={def.aria} width={width} height={height} minWidth={Math.min(width, 640)}>
      {def.actors.map((a, i) => (
        <g key={a.title}>
          <line x1={cx(i)} y1={12 + HEAD_H} x2={cx(i)} y2={height - 6} className="stroke-slate-300 dark:stroke-slate-600" strokeWidth={1.5} strokeDasharray="4 5" />
          <rect x={cx(i) - col / 2 + 10} y={12} width={col - 20} height={HEAD_H} rx={10} strokeWidth={1.5} className={TONES[a.tone].zone} />
          <text x={cx(i)} y={12 + (a.sub ? 23 : 32)} textAnchor="middle" fontSize={13} fontWeight={700} className={TONES[a.tone].title}>
            {t(a.title)}
          </text>
          {a.sub && (
            <text x={cx(i)} y={12 + 41} textAnchor="middle" fontSize={11} className={textSub}>
              {t(a.sub)}
            </text>
          )}
        </g>
      ))}
      {def.steps.map((s, i) => {
        const y = top + i * ROW_H + ROW_H / 2;
        if ("note" in s) {
          const text = t(s.note);
          const w = Math.min(textWidth(text, 12) + 24, width - 20);
          const x = Math.min(Math.max(cx(s.at) - w / 2, 10), width - 10 - w);
          return (
            <g key={i}>
              <rect x={x} y={y - 14} width={w} height={28} rx={8} strokeWidth={1} className="fill-amber-50 stroke-amber-300 dark:fill-amber-950/50 dark:stroke-amber-800" />
              <text x={x + w / 2} y={y + 4} textAnchor="middle" fontSize={12} className={textMain}>
                {text}
              </text>
            </g>
          );
        }
        n++;
        const x1 = cx(s.from);
        const x2 = cx(s.to);
        return (
          <g key={i}>
            <Arrow x1={x1} y1={y + 6} x2={x2} y2={y + 6} flow={s.flow} />
            <text x={(x1 + x2) / 2} y={y - 4} textAnchor="middle" fontSize={12} className={textMain}>
              <tspan fontWeight={700}>{n}. </tspan>
              {t(s.label)}
            </text>
          </g>
        );
      })}
    </DiagramFrame>
  );
}

// --- The diagrams ---

const LIFECYCLE: BoxDef = {
  aria: "help.lcAria",
  width: 900,
  height: 340,
  minWidth: 600,
  nodes: [
    { id: "issue", x: 20, y: 142, w: 190, title: "help.lcIssue", sub: "help.lcIssueSub", tone: "sky" },
    { id: "deploy", x: 355, y: 20, w: 190, title: "help.lcDeploy", sub: "help.lcDeploySub", tone: "orange" },
    { id: "monitor", x: 690, y: 142, w: 190, title: "help.lcMonitor", sub: "help.lcMonitorSub", tone: "teal" },
    { id: "renew", x: 355, y: 264, w: 190, title: "help.lcRenew", sub: "help.lcRenewSub", tone: "emerald" },
    { id: "revoke", x: 690, y: 264, w: 190, title: "help.lcRevoke", sub: "help.lcRevokeSub", tone: "rose" },
  ],
  edges: [
    { from: "issue", to: "deploy", flow: "push" },
    { from: "deploy", to: "monitor", flow: "push" },
    { from: "monitor", to: "renew", flow: "plain" },
    { from: "renew", to: "deploy", flow: "agent", label: "help.lcLoop" },
    { from: "monitor", to: "revoke", flow: "plain", label: "help.lcIfNeeded" },
  ],
};

const PKI: BoxDef = {
  aria: "help.pkiAria",
  width: 900,
  height: 360,
  minWidth: 600,
  nodes: [
    { id: "root", x: 330, y: 20, w: 240, title: "help.pkiRoot", sub: "help.pkiRootSub", tone: "amber" },
    { id: "subA", x: 80, y: 150, w: 240, title: "help.pkiSubA", sub: "help.pkiSubASub", tone: "sky" },
    { id: "subB", x: 580, y: 150, w: 240, title: "help.pkiSubB", sub: "help.pkiSubBSub", tone: "sky" },
    { id: "leafA", x: 20, y: 284, w: 260, title: "help.pkiLeafA", sub: "help.pkiLeafASub" },
    { id: "crl", x: 330, y: 284, w: 240, title: "help.pkiCrl", sub: "help.pkiCrlSub", tone: "slate" },
    { id: "leafB", x: 620, y: 284, w: 260, title: "help.pkiLeafB", sub: "help.pkiLeafBSub" },
  ],
  edges: [
    { from: "root", to: "subA", flow: "plain", label: "help.pkiSigns" },
    { from: "root", to: "subB", flow: "plain", label: "help.pkiSigns" },
    { from: "subA", to: "leafA", flow: "push" },
    { from: "subB", to: "leafB", flow: "push" },
    { from: "subA", to: "crl", flow: "agent" },
    { from: "subB", to: "crl", flow: "agent" },
  ],
};

const MODE_ROW = (i: number) => 10 + i * 122;
const DEPLOY_MODES: BoxDef = {
  aria: "help.dmAria",
  width: 900,
  height: 3 * 122 + 6,
  minWidth: 620,
  groups: [
    { x: 10, y: MODE_ROW(0), w: 880, h: 112, title: "help.dmDirect", tone: "orange" },
    { x: 10, y: MODE_ROW(1), w: 880, h: 112, title: "help.dmRelay", tone: "emerald" },
    { x: 10, y: MODE_ROW(2), w: 880, h: 112, title: "help.dmLocal", tone: "violet" },
  ],
  nodes: [
    { id: "ac1", x: 30, y: MODE_ROW(0) + 40, w: 200, title: "help.dmAutocert", sub: "help.dmAutocertSub" },
    { id: "sys1", x: 670, y: MODE_ROW(0) + 40, w: 200, title: "help.dmSystem", sub: "help.dmSystemSub" },
    { id: "ac2", x: 30, y: MODE_ROW(1) + 40, w: 200, title: "help.dmAutocert", sub: "help.dmAutocertSub" },
    { id: "ag2", x: 350, y: MODE_ROW(1) + 40, w: 200, title: "help.dmRelayAgent", sub: "help.dmRelayAgentSub" },
    { id: "sys2", x: 670, y: MODE_ROW(1) + 40, w: 200, title: "help.dmSystems", sub: "help.dmSystemsSub" },
    { id: "ac3", x: 30, y: MODE_ROW(2) + 40, w: 200, title: "help.dmAutocert", sub: "help.dmAutocertSub" },
    { id: "ag3", x: 350, y: MODE_ROW(2) + 40, w: 200, title: "help.dmLocalAgent", sub: "help.dmLocalAgentSub" },
    { id: "sys3", x: 670, y: MODE_ROW(2) + 40, w: 200, title: "help.dmRole", sub: "help.dmRoleSub" },
  ],
  edges: [
    { from: "ac1", to: "sys1", flow: "push", label: "help.dmPush" },
    { from: "ag2", to: "ac2", flow: "agent", label: "help.dmMtls" },
    { from: "ag2", to: "sys2", flow: "push", label: "help.dmPush" },
    { from: "ag3", to: "ac3", flow: "agent", label: "help.dmMtls" },
    { from: "ag3", to: "sys3", flow: "plain", label: "help.dmLocally" },
  ],
};

const ARCH_COL = (i: number) => 20 + i * 245;
const ARCHITECTURE: BoxDef = {
  aria: "help.arAria",
  width: 1000,
  height: 460,
  minWidth: 720,
  groups: [{ x: 10, y: 104, w: 980, h: 236, title: "help.arServer", tone: "sky" }],
  nodes: [
    { id: "cAdmin", x: ARCH_COL(0), y: 14, w: 225, title: "help.arAdmin", sub: "help.arAdminSub" },
    { id: "cAcme", x: ARCH_COL(1), y: 14, w: 225, title: "help.arAcmeClients", sub: "help.arAcmeClientsSub" },
    { id: "cAgent", x: ARCH_COL(2), y: 14, w: 225, title: "help.arAgents", sub: "help.arAgentsSub" },
    { id: "cAll", x: ARCH_COL(3), y: 14, w: 225, title: "help.arAllClients", sub: "help.arAllClientsSub" },
    { id: "l8443", x: ARCH_COL(0), y: 140, w: 225, title: "help.arL8443", sub: "help.arL8443Sub" },
    { id: "l8444", x: ARCH_COL(1), y: 140, w: 225, title: "help.arL8444", sub: "help.arL8444Sub" },
    { id: "l8446", x: ARCH_COL(2), y: 140, w: 225, title: "help.arL8446", sub: "help.arL8446Sub" },
    { id: "l8080", x: ARCH_COL(3), y: 140, w: 225, title: "help.arL8080", sub: "help.arL8080Sub" },
    { id: "core", x: 40, y: 250, w: 560, h: 64, title: "help.arCore", sub: "help.arCoreSub", tone: "indigo" },
    { id: "vault", x: 630, y: 250, w: 340, h: 64, title: "help.arVault", sub: "help.arVaultSub", tone: "amber" },
    { id: "ca", x: 60, y: 384, w: 300, title: "help.arPublic", sub: "help.arPublicSub" },
    { id: "systems", x: 420, y: 384, w: 300, title: "help.arSystems", sub: "help.arSystemsSub" },
  ],
  edges: [
    { from: "cAdmin", to: "l8443", flow: "plain" },
    { from: "cAcme", to: "l8444", flow: "acme" },
    { from: "cAgent", to: "l8446", flow: "agent" },
    { from: "cAll", to: "l8080", flow: "plain" },
    { from: "core", to: "vault", flow: "plain", both: true },
    { from: "core", to: "ca", flow: "plain", label: "help.arOutbound" },
    { from: "core", to: "systems", flow: "push", label: "help.arPush" },
  ],
};

const ACME_CLIENT: SeqDef = {
  aria: "help.acAria",
  actors: [
    { title: "help.acClient", sub: "help.acClientSub", tone: "teal" },
    { title: "help.acAutocert", sub: "help.acAutocertSub", tone: "sky" },
    { title: "help.acPublicCa", sub: "help.acPublicCaSub", tone: "slate" },
  ],
  steps: [
    { from: 0, to: 1, label: "help.acS1", flow: "acme" },
    { from: 0, to: 1, label: "help.acS2", flow: "acme" },
    { from: 0, to: 1, label: "help.acS3", flow: "acme" },
    { from: 1, to: 0, label: "help.acS4", flow: "plain" },
    { at: 1, note: "help.acNoPreauth" },
    { from: 0, to: 1, label: "help.acS5", flow: "acme" },
    { from: 1, to: 2, label: "help.acS6", flow: "plain" },
    { from: 1, to: 0, label: "help.acS7", flow: "acme" },
  ],
};

const AGENT_CYCLE: SeqDef = {
  aria: "help.agAria",
  actors: [
    { title: "help.agAutocert", sub: "help.agAutocertSub", tone: "sky" },
    { title: "help.agAgent", sub: "help.agAgentSub", tone: "emerald" },
    { title: "help.agSystem", sub: "help.agSystemSub", tone: "violet" },
  ],
  steps: [
    { from: 0, to: 1, label: "help.agS1", flow: "plain" },
    { from: 1, to: 0, label: "help.agS2", flow: "agent" },
    { from: 0, to: 1, label: "help.agS3", flow: "agent" },
    { from: 1, to: 2, label: "help.agS4", flow: "push" },
    { from: 1, to: 0, label: "help.agS5", flow: "agent" },
    { at: 0, note: "help.agNote" },
  ],
};

const CNAME: SeqDef = {
  aria: "help.cnAria",
  actors: [
    { title: "help.cnAutocert", tone: "sky" },
    { title: "help.cnZone", sub: "help.cnZoneSub", tone: "emerald" },
    { title: "help.cnDomain", sub: "help.cnDomainSub", tone: "amber" },
    { title: "help.cnCa", tone: "slate" },
  ],
  steps: [
    { at: 2, note: "help.cnOnce" },
    { from: 0, to: 1, label: "help.cnS1", flow: "push" },
    { from: 0, to: 3, label: "help.cnS2", flow: "plain" },
    { from: 3, to: 2, label: "help.cnS3", flow: "plain" },
    { from: 2, to: 1, label: "help.cnS4", flow: "acme" },
    { from: 3, to: 0, label: "help.cnS5", flow: "plain" },
    { from: 0, to: 1, label: "help.cnS6", flow: "push" },
  ],
};

const ORDER_FLOW: SeqDef = {
  aria: "help.ofAria",
  actors: [
    { title: "help.ofAutocert", tone: "sky" },
    { title: "help.ofZone", tone: "emerald" },
    { title: "help.ofCa", tone: "slate" },
    { title: "help.ofAgent", sub: "help.ofAgentSub", tone: "emerald" },
    { title: "help.ofFirewall", sub: "help.ofFirewallSub", tone: "orange" },
  ],
  steps: [
    { from: 0, to: 1, label: "help.ofS1", flow: "push" },
    { from: 0, to: 2, label: "help.ofS2", flow: "plain" },
    { from: 2, to: 1, label: "help.ofS3", flow: "plain" },
    { from: 2, to: 0, label: "help.ofS4", flow: "plain" },
    { at: 0, note: "help.ofNote" },
    { from: 3, to: 0, label: "help.ofS5", flow: "agent" },
    { from: 3, to: 4, label: "help.ofS6", flow: "push" },
    { from: 3, to: 0, label: "help.ofS7", flow: "agent" },
  ],
};

const box = (def: BoxDef) => () => <BoxDiagram def={def} />;
const seq = (def: SeqDef) => () => <SequenceDiagram def={def} />;

/** Diagram name in the Markdown fence -> component. */
export const DIAGRAMS: Record<string, ComponentType> = {
  network: NetworkDiagram,
  lifecycle: box(LIFECYCLE),
  "pki-hierarchy": box(PKI),
  "deploy-modes": box(DEPLOY_MODES),
  architecture: box(ARCHITECTURE),
  "acme-client": seq(ACME_CLIENT),
  "agent-cycle": seq(AGENT_CYCLE),
  "dns01-cname": seq(CNAME),
  "order-flow": seq(ORDER_FLOW),
};
