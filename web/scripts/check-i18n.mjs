#!/usr/bin/env node
// Checks the internationalization of the web UI. Runs in CI (`make check` or `npm run check:i18n`).
//
//  1. Catalog parity:   every language has exactly the keys of the reference language (de) in every namespace.
//  2. Placeholders:     {name} placeholders match between the languages.
//  3. Usage:            every key used in the code exists; unused keys are reported.
//  4. Hard-coded UI texts: JSX text, attributes (placeholder, title, aria-label, alt) and toast messages must
//     go through t(). Purely technical texts are listed in scripts/i18n-allow.json.
//
// Note: the type check (tsc) additionally ensures that only existing keys are used.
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

// --- Read the catalogs (object literals via AST, without executing them) ---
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
    for (const k of Object.keys(a)) if (!(k in b)) errors.push(`[${lang}] missing key: ${ns}.${k}`);
    for (const k of Object.keys(b)) if (!(k in a)) errors.push(`[${lang}] extra key: ${ns}.${k}`);
    for (const k of Object.keys(a)) if (k in b && placeholders(a[k]) !== placeholders(b[k])) errors.push(`[${lang}] placeholder mismatch: ${ns}.${k} (de {${placeholders(a[k])}} / ${lang} {${placeholders(b[k])}})`);
    for (const k of Object.keys(b)) if (!b[k].trim()) errors.push(`[${lang}] empty value: ${ns}.${k}`);
  }
}

// --- Scan the source files ---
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
  const report = (n, what, text) => errors.push(`${rel}:${line(n)} hardcoded ${what}: "${text.slice(0, 70)}"`);
  const inspectTextExpr = (expr, what) => {
    if (!expr) return;
    if (ts.isParenthesizedExpression(expr)) {
      inspectTextExpr(expr.expression, what);
    } else if (ts.isConditionalExpression(expr)) {
      inspectTextExpr(expr.whenTrue, what);
      inspectTextExpr(expr.whenFalse, what);
    } else if (ts.isStringLiteralLike(expr)) {
      const t = expr.text;
      if (hasWords(t) && !allow.has(t)) report(expr, what, t);
    } else if (ts.isTemplateExpression(expr)) {
      const chunks = [expr.head.text, ...expr.templateSpans.map((sp) => sp.literal.text)];
      for (const raw of chunks) {
        const t = raw.trim();
        const noProto = t.replace(/https?:\/\//g, "");
        if (hasWords(noProto) && !allow.has(t)) report(expr, what, t);
      }
    }
  };
  (function visit(n) {
    if (ts.isStringLiteralLike(n) && /^[a-zA-Z0-9]+\.[a-zA-Z0-9]+$/.test(n.text)) used.add(n.text);
    if (ts.isTemplateExpression(n)) n.templateSpans.forEach(() => {});
    if (ts.isJsxText(n)) {
      const t = decode(n.getText(sf).replace(/\s+/g, " ").trim());
      if (hasWords(t) && !allow.has(t)) report(n, "JSX text", t);
    } else if (ts.isJsxExpression(n) && n.expression && n.parent && (ts.isJsxElement(n.parent) || ts.isJsxFragment(n.parent))) {
      if (ts.isConditionalExpression(n.expression)) {
        inspectTextExpr(n.expression, "JSX conditional text");
      }
    } else if (ts.isJsxAttribute(n) && n.initializer && ["placeholder", "title", "aria-label", "alt", "label"].includes(n.name.getText(sf))) {
      const attrWhat = `attribute ${n.name.getText(sf)}`;
      if (ts.isStringLiteral(n.initializer)) {
        inspectTextExpr(n.initializer, attrWhat);
      } else if (ts.isJsxExpression(n.initializer)) {
        inspectTextExpr(n.initializer.expression, attrWhat);
      }
    } else if (ts.isCallExpression(n) && n.expression.getText(sf) === "pushToast" && n.arguments[1]) {
      inspectTextExpr(n.arguments[1], "toast");
    } else if (ts.isCallExpression(n) && n.expression.getText(sf) === "confirm" && n.arguments[0] && ts.isObjectLiteralExpression(n.arguments[0])) {
      for (const prop of n.arguments[0].properties) {
        if (ts.isPropertyAssignment(prop) && ts.isIdentifier(prop.name) && ["title", "message", "confirmLabel", "requireText"].includes(prop.name.text)) {
          inspectTextExpr(prop.initializer, `confirm.${prop.name.text}`);
        }
      }
    }
    // Password fields need autoComplete or {...secretInputProps}, otherwise browsers fill in the login password
    if ((ts.isJsxSelfClosingElement(n) || ts.isJsxOpeningElement(n)) && n.tagName.getText(sf) === "input") {
      const props = n.attributes.properties;
      const type = props.find((a) => ts.isJsxAttribute(a) && a.name.getText(sf) === "type");
      if (type?.initializer?.getText(sf).includes('"password"') && !props.some((a) => ts.isJsxSpreadAttribute(a) || a.name.getText(sf) === "autoComplete"))
        errors.push(`${rel}:${line(n)} password input without autoComplete/secretInputProps`);
    }
    ts.forEachChild(n, visit);
  })(sf);
}

// Unused keys (warning only – keys can be assembled dynamically)
for (const [ns, keys] of Object.entries(ref)) for (const k of Object.keys(keys)) if (!used.has(`${ns}.${k}`)) warnings.push(`unused: ${ns}.${k}`);
// Used but unknown keys (the namespace must exist so random matches like "a.b" do not interfere)
for (const u of used) {
  const [ns, k] = u.split(".");
  if (ref[ns] && !(k in ref[ns])) errors.push(`unknown key referenced in code: ${u}`);
}

const keyCount = Object.values(ref).reduce((n, o) => n + Object.keys(o).length, 0);
console.log(`i18n: ${LANGS.length} languages (${LANGS.join(", ")}), ${Object.keys(ref).length} namespaces, ${keyCount} keys`);
if (warnings.length) console.log(`Warnings (${warnings.length}):\n  ` + warnings.slice(0, 15).join("\n  ") + (warnings.length > 15 ? `\n  … ${warnings.length - 15} more` : ""));
if (errors.length) {
  console.error(`\nErrors (${errors.length}):\n  ` + errors.join("\n  "));
  process.exit(1);
}
console.log("i18n check passed.");
