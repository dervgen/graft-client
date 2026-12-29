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

test("service-worker and rtc-signaling-bridge never directly invoke fetch/XHR and content/shared/sidepanel/workbench scripts remain 100% network-free", () => {
  for (const bgRel of ["background/service-worker.js", "background/rtc-signaling-bridge.js"]) {
    const bgSrc = stripComments(fs.readFileSync(path.join(extDir, bgRel), "utf8"));
    assert.ok(!/\bfetch\s*\(/.test(bgSrc), `${bgRel} must delegate opt-in console calls through console-client.js only`);
    assert.ok(!bgSrc.includes("XMLHttpRequest"), `${bgRel} must not use XMLHttpRequest`);
  }

  const networkFreeFiles = [
    "content/content.js",
    "content/page-bridge.js",
    "content/gemini-mirror.js",
    "shared/i18n.js",
    "shared/tools.js",
    "shared/modes.js",
    "shared/matcher.js",
    "shared/safe-markdown.js",
    "shared/gemini-dom-adapter.js",
    "shared/rtc-task-client.js",
    "sidepanel/panel.js",
    "sidepanel/panel-render-tasks.js",
    "sidepanel/panel-render-policy.js",
    "sidepanel/panel-events.js",
    "workbench/workbench-port.js",
    "workbench/workbench.js",
  ];
  for (const rel of networkFreeFiles) {
    const src = stripComments(fs.readFileSync(path.join(extDir, rel), "utf8"));
    assert.ok(!src.includes("XMLHttpRequest"), `${rel} must not reference XMLHttpRequest`);
    assert.ok(!/\bfetch\s*\(/.test(src), `${rel} must not invoke fetch()`);
    assert.ok(!src.includes("window.fetch"), `${rel} must not patch window.fetch`);
    assert.ok(!src.includes("globalThis.fetch"), `${rel} must not patch globalThis.fetch`);
    assert.ok(!src.includes("WebSocket"), `${rel} must not open WebSockets`);
    assert.ok(!src.includes("EventSource"), `${rel} must not open EventSource`);
    assert.ok(!src.includes("BardChatUi"), `${rel} must not hook BardChatUi`);
    assert.ok(!src.includes("console-client"), `${rel} must not import console-client`);
  }
});

test("panel.html and workbench.html script references exist and data-i18n keys exist in shared/i18n.js", () => {
  const i18nSrc = fs.readFileSync(path.join(extDir, "shared/i18n.js"), "utf8");
  for (const relHtml of ["sidepanel/panel.html", "workbench/workbench.html"]) {
    const htmlPath = path.join(extDir, relHtml);
    const htmlText = fs.readFileSync(htmlPath, "utf8");

    const scripts = [...htmlText.matchAll(/<script\s+src="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(scripts.length > 0, `${relHtml} must load shared scripts`);
    for (const src of scripts) {
      assert.ok(!src.startsWith("http"), `${relHtml} must not load remote script: ${src}`);
      const resolved = path.resolve(path.dirname(htmlPath), src);
      assert.ok(fs.existsSync(resolved), `${relHtml} script missing: ${src}`);
    }

    const keys = [...htmlText.matchAll(/data-i18n="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(keys.length > 0, `${relHtml} must declare data-i18n keys`);
    for (const key of new Set(keys)) {
      assert.ok(
        i18nSrc.includes(`${key}:`) || i18nSrc.includes(`"${key}":`),
        `data-i18n key missing from shared/i18n.js (${relHtml}): ${key}`,
      );
    }
  }
});
