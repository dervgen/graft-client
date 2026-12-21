import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

test("service-worker does not import console-client.js (zero external calls by default)", () => {
  const sw = stripComments(fs.readFileSync(path.join(extDir, "background/service-worker.js"), "utf8"));
  assert.ok(!sw.includes("console-client"), "service-worker must not wire console-client.js by default");
  assert.ok(!/\bfetch\s*\(/.test(sw), "service-worker must not perform external fetch calls");
  assert.ok(!sw.includes("XMLHttpRequest"), "service-worker must not use XMLHttpRequest");
});

test("content and page-bridge scripts have zero fetch/XHR hooks", () => {
  for (const rel of ["content/content.js", "content/page-bridge.js"]) {
    const src = stripComments(fs.readFileSync(path.join(extDir, rel), "utf8"));
    assert.ok(!src.includes("XMLHttpRequest"), `${rel} must not reference XMLHttpRequest`);
    assert.ok(!src.includes("window.fetch"), `${rel} must not patch window.fetch`);
    assert.ok(!src.includes("globalThis.fetch"), `${rel} must not patch globalThis.fetch`);
    assert.ok(!src.includes("BardChatUi"), `${rel} must not hook BardChatUi`);
  }
});

test("panel.html script references exist and data-i18n keys exist in shared/i18n.js", () => {
  const panelPath = path.join(extDir, "sidepanel/panel.html");
  const panelHTML = fs.readFileSync(panelPath, "utf8");
  const i18nSrc = fs.readFileSync(path.join(extDir, "shared/i18n.js"), "utf8");

  const scripts = [...panelHTML.matchAll(/<script\s+src="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(scripts.length > 0, "panel.html must load shared scripts");
  for (const src of scripts) {
    assert.ok(!src.startsWith("http"), `panel.html must not load remote script: ${src}`);
    const resolved = path.resolve(path.dirname(panelPath), src);
    assert.ok(fs.existsSync(resolved), `panel.html script missing: ${src}`);
  }

  const keys = [...panelHTML.matchAll(/data-i18n="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(keys.length > 0, "panel.html must declare data-i18n keys");
  for (const key of new Set(keys)) {
    assert.ok(
      i18nSrc.includes(`${key}:`) || i18nSrc.includes(`"${key}":`),
      `data-i18n key missing from shared/i18n.js: ${key}`,
    );
  }
});
