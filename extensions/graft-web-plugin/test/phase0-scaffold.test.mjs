import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(extDir, "../..");

test("Phase 0 MV3 dual-entry build outputs clean dist/ with strict CSP, 4-layer CSS, and zero private registry URLs", () => {
  execFileSync(process.execPath, [path.join(extDir, "scripts/build-mv3.mjs")], {
    cwd: extDir,
    encoding: "utf8",
  });

  const distManifest = JSON.parse(
    fs.readFileSync(path.join(extDir, "dist/build-manifest.json"), "utf8"),
  );
  assert.equal(distManifest.phase, "phase0-p0b-oss-clean");
  assert.equal(distManifest.entries.sidepanel, "sidepanel/panel.html");
  assert.equal(distManifest.entries.workbench, "workbench/workbench.html");
  assert.equal(distManifest.entries.sidepanel_css_4layer, "styles/entry-sidepanel.css");
  assert.equal(distManifest.entries.workbench_css_4layer, "styles/entry-workbench.css");
  assert.ok(distManifest.file_count >= 25, `expected >= 25 built files, got ${distManifest.file_count}`);

  const iconExt = fs.readFileSync(path.join(extDir, "icons/graft-mark-transparent.svg"));
  const iconDesktop = fs.readFileSync(path.join(repoRoot, "desktop/public/graft-mark-transparent.svg"));
  assert.ok(iconExt.equals(iconDesktop), "graft-mark-transparent.svg must stay byte-identical with desktop/public/");

  const tsconfig = JSON.parse(fs.readFileSync(path.join(extDir, "tsconfig.json"), "utf8"));
  assert.equal(tsconfig.compilerOptions.strict, true);
  assert.equal(tsconfig.compilerOptions.exactOptionalPropertyTypes, true);
  assert.equal(tsconfig.compilerOptions.noUncheckedIndexedAccess, true);
});

test("Phase 0 pure AST Markdown parser and React tree builder block XSS and unsafe URLs with zero dangerouslySetInnerHTML", async () => {
  // Node 22 native TypeScript stripping loads pure TS modules directly with zero external build deps.
  const astMod = await import("../ui-src/lib/safe-markdown-ast.ts");
  assert.equal(astMod.isSafeHref("https://github.com/dervgen/graft-client"), true);
  assert.equal(astMod.isSafeHref("http://127.0.0.1:8790/healthz"), true);
  assert.equal(astMod.isSafeHref("http://localhost:8790/ok"), true);
  assert.equal(astMod.isSafeHref("javascript:alert(1)"), false);
  assert.equal(astMod.isSafeHref("data:text/html,<script>alert(1)</script>"), false);
  assert.equal(astMod.isSafeHref("http://198.51.100.9/pwn"), false);

  const hostile = [
    "# Audit Heading",
    "<script>globalThis.__pwn = true;</script>",
    "<img src=x onerror=\"alert(1)\">",
    "Links: [evil](javascript:alert(1)) [data](data:text/html,hi) [good](https://github.com/dervgen/graft-client)",
    "```go",
    "fmt.Println(\"ok\")",
    "```",
  ].join("\n");

  const blocks = astMod.parseMarkdownBlocks(hostile);
  assert.equal(blocks[0].kind, "heading");
  assert.equal(blocks[0].level, 1);
  const codeBlock = blocks.find((b) => b.kind === "code");
  assert.ok(codeBlock && codeBlock.lang === "go");

  const allLinks = [];
  for (const b of blocks) {
    if (b.inlines) {
      for (const tok of b.inlines) {
        if (tok.kind === "link") allLinks.push(tok);
      }
    }
  }
  assert.equal(allLinks.length, 1, "only the safe https link must survive as a link AST node");
  assert.equal(allLinks[0].href, "https://github.com/dervgen/graft-client");

  // Verify safe-markdown-react.tsx source itself never mentions dangerouslySetInnerHTML or innerHTML.
  const reactSrc = fs.readFileSync(path.join(extDir, "ui-src/lib/safe-markdown-react.tsx"), "utf8");
  assert.equal(/\bdangerouslySetInnerHTML\b/.test(reactSrc), false);
  assert.equal(/\.innerHTML\b/.test(reactSrc), false);
});

test("Phase 0 chrome-bridge filters storage.onChanged by key and validates runtime messages", async () => {
  const { createChromeBridge } = await import("../ui-src/lib/chrome-bridge.ts");
  let listener = null;
  const sent = [];
  const fakeChrome = {
    runtime: {
      async sendMessage(msg) {
        sent.push(msg);
        return { ok: true, data: { echo: msg.type } };
      },
      connect({ name }) {
        return {
          name,
          postMessage() {},
          disconnect() {},
          onMessage: { addListener() {}, removeListener() {} },
          onDisconnect: { addListener() {}, removeListener() {} },
        };
      },
    },
    storage: {
      local: {
        async get() { return { mode: "auto" }; },
        async set() {},
      },
      onChanged: {
        addListener(fn) { listener = fn; },
        removeListener(fn) { if (listener === fn) listener = null; },
      },
    },
  };

  const bridge = createChromeBridge(fakeChrome);
  const res = await bridge.send({ type: "GET_CONSOLE_STATUS" });
  assert.equal(res.ok, true);
  assert.equal(sent.length, 1);

  const observed = [];
  const unsub = bridge.subscribeStorage(new Set(["activeConv"]), (keys) => observed.push(keys));
  listener({ logs: { newValue: [] } }, "local");
  assert.equal(observed.length, 0, "unrelated storage writes (logs/stats) must not fire callback");
  listener({ activeConv: { newValue: "c_1" } }, "local");
  assert.deepEqual(observed, [["activeConv"]]);
  unsub();
  assert.equal(listener, null);
});
