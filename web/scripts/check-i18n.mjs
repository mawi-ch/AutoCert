#!/usr/bin/env node
// Prüft die Internationalisierung der Web-UI. Läuft in CI (`make check` bzw. `npm run check:i18n`).
//
//  1. Katalog-Parität:  jede Sprache hat in jedem Namespace exakt die Schlüssel der Referenzsprache (de).
//  2. Platzhalter:      {name}-Platzhalter stimmen zwischen den Sprachen überein.
//  3. Verwendung:       jeder im Code benutzte Schlüssel existiert; ungenutzte Schlüssel werden gemeldet.
//  4. Hartkodierte UI-Texte: JSX-Text, Attribute (placeholder, title, aria-label, alt) und Toast-Meldungen müssen
//     über t() laufen. Rein technische Texte stehen in scripts/i18n-allow.json.
//
// Hinweis: Die Typprüfung (tsc) stellt zusätzlich sicher, dass nur existierende Schlüssel verwendet werden.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const src = path.join(root, "src");
const localesDir = path.join(src, "i18n", "locales");
const LANGS = fs.readdirSync(localesDir).filter((d) => fs.statSync(path.join(localesDir, d)).isDirectory());
const REF = "de";
const errors = [];
const warnings = [];

// --- Kataloge einlesen (Objekt-Literale per AST, ohne Ausführung) ---
function readCatalog(lang) {
  const out = {};
  const dir = path.join(localesDir, lang);
  for (const file of fs.readdirSync(dir)) {
    if (file === "index.ts" || !file.endsWith(".ts")) continue;
    const ns = file.replace(/\.ts$/, "");
    const sf = ts.createSourceFile(file, fs.readFileSync(path.join(dir, file), "utf8"), ts.ScriptTarget.ES2022, true);
    const entries = {};
    const visit = (n) => {
      if (ts.isObjectLiteralExpression(n) && !Object.keys(entries).length) {
        for (const p of n.properties) {
          if (ts.isPropertyAssignment(p) && (ts.isStringLiteralLike(p.initializer))) {
            const name = ts.isIdentifier(p.name) ? p.name.text : ts.isStringLiteral(p.name) ? p.name.text : null;
            if (name) entries[name] = p.initializer.text;
          }
        }
        return;
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
    out[ns] = entries;
  }
  return out;
}
const catalogs = Object.fromEntries(LANGS.map((l) => [l, readCatalog(l)]));
const ref = catalogs[REF];
const placeholders = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");

for (const lang of LANGS) {
  if (lang === REF) continue;
  for (const ns of new Set([...Object.keys(ref), ...Object.keys(catalogs[lang])])) {
    const a = ref[ns] ?? {}, b = catalogs[lang][ns] ?? {};
    for (const k of Object.keys(a)) if (!(k in b)) errors.push(`[${lang}] fehlt: ${ns}.${k}`);
    for (const k of Object.keys(b)) if (!(k in a)) errors.push(`[${lang}] überzählig: ${ns}.${k}`);
    for (const k of Object.keys(a)) if (k in b && placeholders(a[k]) !== placeholders(b[k])) errors.push(`[${lang}] Platzhalter weichen ab: ${ns}.${k} (de {${placeholders(a[k])}} / ${lang} {${placeholders(b[k])}})`);
    for (const k of Object.keys(b)) if (!b[k].trim()) errors.push(`[${lang}] leerer Text: ${ns}.${k}`);
  }
}

// --- Quelltexte durchsuchen ---
const allow = new Set(JSON.parse(fs.readFileSync(path.join(root, "scripts", "i18n-allow.json"), "utf8")));
const decode = (s) => s.replace(/&apos;/g, "'").replace(/&quot;/g, '"').replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
const hasWords = (s) => /[A-Za-zÄÖÜäöüß]{3,}/.test(s);
const used = new Set();
const sourceFiles = [];
(function walkDir(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) { if (e.name !== "locales") walkDir(p); }
    else if (/\.(ts|tsx)$/.test(e.name)) sourceFiles.push(p);
  }
})(src);

for (const file of sourceFiles) {
  const rel = path.relative(src, file);
  const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.ES2022, true, file.endsWith("x") ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const line = (n) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const report = (n, what, text) => errors.push(`${rel}:${line(n)} hartkodierter ${what}: "${text.slice(0, 70)}"`);
  (function visit(n) {
    if (ts.isStringLiteralLike(n) && /^[a-zA-Z0-9]+\.[a-zA-Z0-9]+$/.test(n.text)) used.add(n.text);
    if (ts.isTemplateExpression(n)) n.templateSpans.forEach(() => {});
    if (ts.isJsxText(n)) {
      const t = decode(n.getText(sf).replace(/\s+/g, " ").trim());
      if (hasWords(t) && !allow.has(t)) report(n, "JSX-Text", t);
    } else if (ts.isJsxAttribute(n) && n.initializer && ts.isStringLiteral(n.initializer) && ["placeholder", "title", "aria-label", "alt", "label"].includes(n.name.getText(sf))) {
      const t = n.initializer.text;
      if (hasWords(t) && !allow.has(t)) report(n, `Attribut ${n.name.getText(sf)}`, t);
    } else if (ts.isCallExpression(n) && n.expression.getText(sf) === "pushToast" && n.arguments[1]) {
      const a = n.arguments[1];
      if (ts.isStringLiteralLike(a) || ts.isTemplateExpression(a)) {
        const t = ts.isStringLiteralLike(a) ? a.text : a.getText(sf).slice(1, -1);
        if (hasWords(t) && !allow.has(t)) report(a, "Toast", t);
      }
    }
    // Passwortfelder brauchen autoComplete oder {...secretInputProps}, sonst füllen Browser das Login-Passwort ein
    if ((ts.isJsxSelfClosingElement(n) || ts.isJsxOpeningElement(n)) && n.tagName.getText(sf) === "input") {
      const props = n.attributes.properties;
      const type = props.find((a) => ts.isJsxAttribute(a) && a.name.getText(sf) === "type");
      if (type?.initializer?.getText(sf).includes('"password"') && !props.some((a) => ts.isJsxSpreadAttribute(a) || a.name.getText(sf) === "autoComplete"))
        errors.push(`${rel}:${line(n)} Passwortfeld ohne autoComplete/secretInputProps`);
    }
    ts.forEachChild(n, visit);
  })(sf);
}

// Unbenutzte Schlüssel (nur Warnung – Schlüssel können dynamisch zusammengesetzt werden)
for (const [ns, keys] of Object.entries(ref)) for (const k of Object.keys(keys)) if (!used.has(`${ns}.${k}`)) warnings.push(`unbenutzt: ${ns}.${k}`);
// Verwendete, aber unbekannte Schlüssel (Namespace muss existieren, damit Zufallstreffer wie "a.b" nicht stören)
for (const u of used) {
  const [ns, k] = u.split(".");
  if (ref[ns] && !(k in ref[ns])) errors.push(`unbekannter Schlüssel im Code: ${u}`);
}

const keyCount = Object.values(ref).reduce((n, o) => n + Object.keys(o).length, 0);
console.log(`i18n: ${LANGS.length} Sprachen (${LANGS.join(", ")}), ${Object.keys(ref).length} Namespaces, ${keyCount} Schlüssel`);
if (warnings.length) console.log(`Warnungen (${warnings.length}):\n  ` + warnings.slice(0, 15).join("\n  ") + (warnings.length > 15 ? `\n  … ${warnings.length - 15} weitere` : ""));
if (errors.length) {
  console.error(`\nFehler (${errors.length}):\n  ` + errors.join("\n  "));
  process.exit(1);
}
console.log("i18n-Prüfung bestanden.");
