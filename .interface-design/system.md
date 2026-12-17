# AutoCert interface system

Decisions behind the web UI (`web/`). Read this before building or restyling a screen; extend it when a new
pattern is used twice. Values here are the ones in the code – if they disagree, the code is wrong or this file
is out of date: fix one of them.

## Direction

- **Who:** an admin at a large monitor, mornings with coffee: "Is everything fine? What needs me today?"
  Now and then: connect a new system, get a new certificate.
- **Feel:** a calm control room – dense, factual, quiet. Colour only where it means something.
- **Focal point per view:** the work, not the furniture. "Today" leads with *Needs you*; lists are the main
  content, creating something happens in a side panel next to the list.
- **Rejected defaults:** KPI tiles on top (→ work list), form left / list right (→ list + side panel),
  modal with many tabs (→ side panel, the important part on top), one-off colours per button.

## Signature: the lifeline

`components/Lifeline.tsx` – one thin bar per certificate: issued on the left, expiry on the right, the filled
part is the time used (neutral when fine, amber in the warning window, rose when critical or expired). A
blue tick marks the planned renewal, a dot per assigned system shows the rollout (green rolled out, amber
pending, rose failed; failed dots are drawn last). Used in the certificate list, the certificate detail and
"Today". Math in `lib/certState.ts` (`lifeline`), tested.

## Tokens (`web/src/index.css`)

Semantic colours via `@theme inline` → CSS variables, switched by `.dark`. Light and dark are equal citizens;
check both. Use the token utilities (`bg-surface`, `text-ink-muted`, `border-line` …), not raw slate/sky.

| Token | Light | Dark | Use |
| :--- | :--- | :--- | :--- |
| `canvas` | `#f6f7f9` | `#0a0f1a` | page and sidebar background (same colour – no "sidebar world") |
| `surface` | `#ffffff` | `#0f1623` | panels, lists, side panels |
| `raised` | `#eef1f5` | `#161f2e` | hover rows, secondary hover |
| `inset` | `#f1f4f8` | `#070b13` | inputs, code/log boxes (inputs are darker than their surroundings) |
| `line` | `rgb(15 23 42 / .10)` | `rgb(255 255 255 / .08)` | dividers, panel borders |
| `line-strong` | `rgb(15 23 42 / .18)` | `rgb(255 255 255 / .14)` | control borders, emphasis |
| `ink` | `#0f172a` | `#e7ecf3` | primary text |
| `ink-muted` | `#475569` | `#9aa6b8` | secondary text, labels |
| `ink-faint` | `#64748b` | `#7b8799` | metadata, timestamps, placeholders |
| `accent` | `#0369a1` | `#0369a1` | the one action colour (primary button fill) |
| `accent-hover` | `#075985` | `#0c7bbd` | primary hover |
| `accent-ink` | `#0369a1` | `#5cb8ec` | accent as text/lines on surfaces (links, progress, focus border) |
| `accent-soft` | `rgb(3 105 161 / .09)` | `rgb(92 184 236 / .10)` | selected tile, first-steps band |

**Status colours** are tokens and appear only with meaning: `ok` = ok/rolled out, `warn` = warning/waiting,
`bad` = failed/critical (`index.css`, light and dark). `text-<s>-ink` for text (>= 4.5:1), `bg-<s>` for dots and the
danger button, tints with opacity: soft box `border-<s>/30 bg-<s>/5`, badge `bg-<s>/15 text-<s>-ink`. No raw
`emerald/amber/rose/sky` classes outside diagrams (SVG fill/stroke) and always-dark blocks (code, login, toasts).

## Depth, spacing, type

- **Depth:** lines only. Borders `line`/`line-strong`; no shadows except overlays (side panel, menus, dialogs).
  No card inside a card – group inside a panel with `divide-y divide-line` or space.
- **Radius:** controls `rounded-lg` (8 px), panels `rounded-xl` (12 px), badges `rounded-full`.
- **Spacing:** 4 px base. Panel header `px-5 py-3`, list rows `px-5 py-2.5`–`py-3`, side panel body `px-6 py-5`,
  section gap `space-y-6`, field gap `space-y-3`/`gap-3`.
- **Width:** `main` up to `max-w-[100rem]`, `xl:px-8`. One width: every page – lists, settings and
  forms – uses the full content width; no `max-w-*` on page blocks (a paragraph may keep `max-w-3xl` as reading width).
  Form sections stack in one column – never two form cards side by side; inside a section the fields sit in a
  `grid gap-3 md:grid-cols-2` (or `-3`) so inputs stay short, a single field takes the left column. Placeholders are always in the UI font, also in monospace fields. Long text in containers that can shrink (`min-w-0`,
  `break-words`).
- **Type:** Inter with system fallbacks, JetBrains Mono for code, hierarchy by weight and colour more than size.
  Page title 22 px/600 (`PageHeader`), section title `text-base font-semibold`, body `text-sm`, meta `text-xs`
  in `ink-muted`/`ink-faint`. Mono only for technical values (CN, serial, thumbprint, URL, command).
  Numbers that change: `tabular-nums`.
- **Motion:** only the side panel slides in (`panel-in`, 200 ms, `cubic-bezier(0.23,1,0.32,1)`, `motion-safe`);
  buttons `active:scale-[0.98]`. Nothing else animates.

## Components (`web/src/components/…`)

| Component | Measurements / rules |
| :--- | :--- |
| `ui/Button` (`buttonClass`) | `primary` (accent, one per view), `secondary` (surface + line-strong), `ghost`, `danger` (bad, destructive confirm); `sm` h-8 px-3 text-xs, `md` h-9 px-4 text-sm; radius lg, 600 |
| `ui/PageHeader` | icon + 22 px title + one sentence; the page's main action in `actions` |
| `ui/SidePanel` | right drawer, `max-w-3xl`, header h-14, optional footer (Back left, Next/primary right); Esc and backdrop close, Tab trapped, focus returns; plain layer (not `<dialog>`) so toasts and confirms stay visible |
| `ui/Steps` | `StepBar` (n equal segments, h-1, earlier steps clickable, later only via Next), `Hint` (one per step, info icon in accent-ink, optional "More" into the manual), `fieldInput` (h-9, inset, line-strong), `fieldLabel` (text-xs ink-muted) |
| `ui/ActionMenu` | `<details>` dropdown: icon, label, one-line hint per item; Esc closes |
| `ui/ListPanel` (`ListPanel`, `FormPanel`, `listRow`) | list as the page: header `min-h-14 px-5 py-3`, title `text-sm font-semibold` + count, action right, optional one-line `hint`, rows `px-5 py-3` with `divide-y`, `table` mode for tables, `empty` = sentence + next step; `FormPanel` = side panel with Cancel / submit in the footer (button bound via `form` attribute) |
| `ui/Section` | settings block: same header as `ListPanel` (title with optional icon, one-line `hint`, `action` right), body `px-5 py-4 space-y-4`; a page's form may span several sections with the save button below them on the right |
| `Lifeline` | see signature; caption `text-xs ink-muted tabular-nums` |
| `ErrorText` / `ErrorHintLine` | known failures (`lib/certState.ts` `errorHint`: dns, refused, timeout, auth, tls) as cause + action, raw text in "Technical message"; unknown errors stay raw |
| `SubTabBar` | underline tabs (`border-b-2`), active tab marked in the accent |
| `Callout` | page-level warnings only (setup gaps), never for routine status |

## Patterns

- **Guided flows** (`ConnectSystemPanel`, `NewCertificatePanel`): side panel, `StepBar`, one question as the
  step heading, at most one `Hint`, missing prerequisites named on the first step with a button to fix them,
  rare options linked to the full form instead of shown. Routes: `#/targets/targets/new[/<certId>]`,
  `#/targets/agents/new`, `#/vault/new[/internal|/public]`; `useSubTab` reads only the first segment.
- **Lists:** the list is the page; filters in a bar on top (`h-9` controls), "New …" on the right.
  Empty state = one sentence + the next step as a button.
- **Work list** (`lib/certState.ts` `attention`): only what needs a person, worst first, one action each.
  What AutoCert handles itself (auto-renewing certificates, agent mTLS) never appears.
- **Status in words:** never show raw server values (`queued_for_agent:<id>`, `error: …`); translate them.
- **Live checks** show only what would fail; nothing to read when all is fine.
- **Destructive actions** via `useConfirm()`; unavailable controls hidden with `useCan()`.

## Checks before showing a screen

Playwright at 390/768/1024/1440/1920 px, de + en, light + dark: no horizontal overflow, no console errors,
visible keyboard focus. Squint test: hierarchy still readable, nothing shouting. Swap test: would a template
look the same? Then a decision is missing.

## Migration status (2026-12-17)

All views use the colour tokens; primary actions everywhere use the one accent (no more emerald or sky buttons).
Deliberate exceptions: the login page (always dark), dimmed backdrops behind overlays (`bg-slate-950/xx`) and
code/log boxes that stay dark in both modes (`bg-slate-950`).

Lists with a create form use `ListPanel` + `FormPanel` (`components/ui/ListPanel.tsx`): monitoring endpoints and
incidents, ACME accounts, DNS providers, tenants, users, EST profiles, CRL publishers, the CAs in the PKI overview
(full issue form at `#/pki/overview/issue`). Pages whose form *is* the content keep it in the page, split into `ui/Section`s: system settings, security & backup,
audit archive, SSO, AD enrollment, account, probe, order certificate, EAB, root/sub-CA creation. Form buttons are
`ui/Button` at normal size, right-aligned (only the login page keeps a full-width button). An on/off switch shows only
the action that is possible now. Toasts sit top right (`top-16`), never over side-panel or dialog footers. Every
`<details>` summary gets a chevron from `index.css` unless it has `summary-plain` (menus). Setup wizard and firewall matrix
use the same pieces (firewall rules as a `ListPanel` table with a direction filter). Help keeps its own dialog layout.
