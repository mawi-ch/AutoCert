// Run with `npm test` (node --test, Node 22 strips the types).
import { test } from "node:test";
import assert from "node:assert/strict";
import { ANCHOR_LINE, linkTarget, outline, slugify, splitTarget } from "./outline.ts";

test("slugify keeps letters of any script and drops markup", () => {
  assert.equal(slugify("2. Was der Agent kann"), "2-was-der-agent-kann");
  assert.equal(slugify("Öffentliche Zertifikate & `DNS-01`"), "offentliche-zertifikate-dns-01");
  assert.equal(slugify("[Kapitel 9](./09-architecture.md)"), "kapitel-9");
});

test("outline lists ## and ### outside code fences with unique ids", () => {
  const md = [
    "# 05 – Title",
    "## 1. Intro",
    "```powershell",
    "# PowerShell comment",
    "## not a heading",
    "```",
    "### Detail",
    "## 1. Intro",
  ].join("\n");
  const got = outline(md);
  assert.deepEqual(
    got.map(({ level, text, id }) => ({ level, text, id })),
    [
      { level: 2, text: "1. Intro", id: "1-intro" },
      { level: 3, text: "Detail", id: "detail" },
      { level: 2, text: "1. Intro", id: "1-intro-2" },
    ],
  );
  assert.match(got[0].body, /PowerShell comment/);
  assert.equal(got[1].body, "");
});

test("linkTarget keeps unsafe schemes out of the viewer", () => {
  assert.deepEqual(linkTarget("https://example.org/x"), { kind: "external", href: "https://example.org/x" });
  assert.deepEqual(linkTarget("./09-architecture.md"), { kind: "doc", chapter: "09-architecture.md", anchor: null });
  assert.deepEqual(linkTarget("05-target-connectors-and-agent.md#agent"), {
    kind: "doc",
    chapter: "05-target-connectors-and-agent.md",
    anchor: "agent",
  });
  assert.deepEqual(linkTarget("#agent"), { kind: "doc", chapter: null, anchor: "agent" });
  assert.deepEqual(linkTarget("javascript:alert(1)"), { kind: "none" });
  assert.deepEqual(linkTarget("../../LICENSE"), { kind: "none" });
});

test("splitTarget and anchor lines", () => {
  assert.deepEqual(splitTarget("04-x.md#acme-clients"), { chapter: "04-x.md", anchor: "acme-clients" });
  assert.deepEqual(splitTarget("changelog"), { chapter: "changelog", anchor: null });
  assert.equal(ANCHOR_LINE.exec('<a id="agent"></a>')?.[1], "agent");
  assert.equal(ANCHOR_LINE.exec('<a id="x" onclick="y"></a>'), null);
});
