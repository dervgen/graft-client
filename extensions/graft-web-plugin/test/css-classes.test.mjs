import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function collectDefinedCssClasses(cssText) {
  const stripped = cssText
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/url\([^)]*\)/gi, "")
    .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, "");
  const classes = new Set();
  for (const m of stripped.matchAll(/\.([a-zA-Z_][a-zA-Z0-9_-]*)/g)) {
    classes.add(m[1]);
  }
  return classes;
}

function collectHtmlClasses(htmlText) {
  const refs = [];
  for (const m of htmlText.matchAll(/\bclass="([^"]+)"/g)) {
    for (const token of m[1].split(/\s+/)) {
      if (token) refs.push(token);
    }
  }
  return refs;
}

function collectJsClasses(jsText) {
  const refs = [];
  for (const m of jsText.matchAll(/\.className\s*=\s*"([^"]+)"/g)) {
    for (const token of m[1].split(/\s+/)) {
      if (token) refs.push(token);
    }
  }
  for (const m of jsText.matchAll(/\.classList\.(?:add|remove|toggle)\(\s*"([^"]+)"/g)) {
    if (m[1]) refs.push(m[1]);
  }
  for (const m of jsText.matchAll(/createModeButtonClass\([^,]+,\s*[^,]+,\s*"([^"]+)"\)/g)) {
    if (m[1]) refs.push(m[1]);
  }
  return refs;
}

test("every static CSS class in sidepanel/panel.html and panel*.js is defined in panel.css, with zero fractional px and zero inline styles", () => {
  const css = fs.readFileSync(path.join(extDir, "sidepanel/panel.css"), "utf8");
  const html = fs.readFileSync(path.join(extDir, "sidepanel/panel.html"), "utf8");

  const defined = collectDefinedCssClasses(css);
  const missing = [];
  for (const cls of new Set(collectHtmlClasses(html))) {
    if (!defined.has(cls)) missing.push(`panel.html: .${cls}`);
  }
  for (const rel of [
    "sidepanel/panel.js",
    "sidepanel/panel-render-tasks.js",
    "sidepanel/panel-render-policy.js",
    "sidepanel/panel-events.js",
  ]) {
    const js = fs.readFileSync(path.join(extDir, rel), "utf8");
    for (const cls of new Set(collectJsClasses(js))) {
      if (!defined.has(cls)) missing.push(`${rel}: .${cls}`);
    }
  }

  assert.deepEqual(missing, [], `Undefined CSS classes in sidepanel:\n${missing.join("\n")}`);
  assert.equal(/\sstyle\s*=/i.test(html), false, "panel.html must not contain inline style attributes");
  assert.equal(/\b\d+\.\d+px\b/.test(css), false, "panel.css must not use fractional px sizes");
});

test("every static CSS class in workbench.html, workbench.js, workbench-port.js, workbench-render.js, and safe-markdown.js is defined in workbench.css", () => {
  const css = fs.readFileSync(path.join(extDir, "workbench/workbench.css"), "utf8");
  const html = fs.readFileSync(path.join(extDir, "workbench/workbench.html"), "utf8");
  const js = fs.readFileSync(path.join(extDir, "workbench/workbench.js"), "utf8");
  const portJs = fs.readFileSync(path.join(extDir, "workbench/workbench-port.js"), "utf8");
  const renderJs = fs.readFileSync(path.join(extDir, "workbench/workbench-render.js"), "utf8");
  const mdJs = fs.readFileSync(path.join(extDir, "shared/safe-markdown.js"), "utf8");

  const defined = collectDefinedCssClasses(css);
  const missing = [];
  for (const cls of new Set(collectHtmlClasses(html))) {
    if (!defined.has(cls)) missing.push(`workbench.html: .${cls}`);
  }
  for (const cls of new Set(collectJsClasses(js))) {
    if (!defined.has(cls)) missing.push(`workbench.js: .${cls}`);
  }
  for (const cls of new Set(collectJsClasses(portJs))) {
    if (!defined.has(cls)) missing.push(`workbench-port.js: .${cls}`);
  }
  for (const cls of new Set(collectJsClasses(renderJs))) {
    if (!defined.has(cls)) missing.push(`workbench-render.js: .${cls}`);
  }
  for (const cls of new Set(collectJsClasses(mdJs))) {
    if (!defined.has(cls)) missing.push(`safe-markdown.js: .${cls}`);
  }

  assert.deepEqual(missing, [], `Undefined CSS classes in workbench:\n${missing.join("\n")}`);
  assert.equal(/\sstyle\s*=/i.test(html), false, "workbench.html must not contain inline style attributes");
  assert.equal(/\b\d+\.\d+px\b/.test(css), false, "workbench.css must not use fractional px sizes");
  assert.ok(!css.includes("--accent-light:"), "workbench.css must not duplicate SSOT --accent-light");
  const tokIdx = html.indexOf('href="../sidepanel/tokens.generated.css"');
  const themeIdx = html.indexOf('href="../sidepanel/theme-vars.css"');
  const wbIdx = html.indexOf('href="workbench.css"');
  assert.ok(tokIdx >= 0 && themeIdx > tokIdx && wbIdx > themeIdx, "workbench.html must link tokens.generated.css -> theme-vars.css -> workbench.css");
  assert.ok(css.includes("@media (max-width: 820px)"), "workbench.css must support narrow-viewport collapse");
  assert.ok(css.includes("@media (pointer: coarse)"), "workbench.css must define coarse-pointer touch targets");
  assert.ok(css.includes("@media (prefers-reduced-motion: reduce)"), "workbench.css must respect prefers-reduced-motion");
  assert.ok(css.includes("@media (forced-colors: active)"), "workbench.css must support forced-colors");
  assert.equal((html.match(/class="wb-subtab[^"]*"\s+role="tab"/g) || []).length, 6, "all 6 workbench subtabs must declare role=tab");
  assert.ok(html.includes('id="wb-rtc-records" class="wb-rtc-records" role="tabpanel"'), "workbench records container must declare role=tabpanel");
});
