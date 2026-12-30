import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(extDir, "../..");

function readPngDimensions(filePath) {
  const buf = fs.readFileSync(filePath);
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  assert.ok(buf.subarray(0, 8).equals(sig), `${filePath} is not a valid PNG`);
  assert.equal(buf.subarray(12, 16).toString("ascii"), "IHDR", `${filePath} missing IHDR`);
  return {
    width: buf.readUInt32BE(16),
    height: buf.readUInt32BE(20),
  };
}

function assertFileExists(relPath) {
  const abs = path.join(extDir, relPath);
  assert.ok(fs.existsSync(abs), `missing referenced file: ${relPath}`);
  return abs;
}

// 1. Manifest V3 structural checks.
const manifest = JSON.parse(fs.readFileSync(path.join(extDir, "manifest.json"), "utf8"));
assert.equal(manifest.manifest_version, 3, "manifest_version must be 3");
assert.equal(manifest.default_locale, "en", "default_locale must be en");
assert.ok(
  Number.parseInt(String(manifest.minimum_chrome_version || "0"), 10) >= 114,
  "minimum_chrome_version must be >= 114 for chrome.sidePanel",
);
assert.ok(manifest.side_panel && manifest.side_panel.default_path, "side_panel.default_path required");
assertFileExists(manifest.side_panel.default_path);
assert.ok(manifest.action && !manifest.action.default_popup, "action must not define default_popup when using openPanelOnActionClick");
assert.ok(manifest.background && manifest.background.service_worker, "service_worker required");
assertFileExists(manifest.background.service_worker);
assert.deepEqual(
  manifest.permissions,
  ["storage", "sidePanel", "alarms", "tabGroups"],
  "permissions must stay minimal",
);
assert.deepEqual(
  manifest.host_permissions,
  ["https://gemini.google.com/*"],
  "host_permissions must stay scoped to gemini.google.com",
);
assert.deepEqual(
  manifest.optional_host_permissions,
  ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"],
  "optional_host_permissions must only allow expected safe schemes",
);
assertFileExists("_locales/en/messages.json");
assertFileExists("_locales/zh_CN/messages.json");

for (const [sizeStr, relPath] of Object.entries(manifest.icons || {})) {
  const abs = assertFileExists(relPath);
  const dims = readPngDimensions(abs);
  const expected = Number.parseInt(sizeStr, 10);
  assert.equal(dims.width, expected, `${relPath} width must be ${expected}`);
  assert.equal(dims.height, expected, `${relPath} height must be ${expected}`);
}
for (const [sizeStr, relPath] of Object.entries(manifest.action.default_icon || {})) {
  const abs = assertFileExists(relPath);
  const dims = readPngDimensions(abs);
  const expected = Number.parseInt(sizeStr, 10);
  assert.equal(dims.width, expected, `${relPath} action icon width must be ${expected}`);
  assert.equal(dims.height, expected, `${relPath} action icon height must be ${expected}`);
}

let hasMainWorldBridge = false;
for (const cs of manifest.content_scripts || []) {
  assert.deepEqual(cs.matches, ["https://gemini.google.com/*"]);
  for (const js of cs.js || []) assertFileExists(js);
  for (const css of cs.css || []) assertFileExists(css);
  if (cs.world === "MAIN" && cs.run_at === "document_start") {
    hasMainWorldBridge = true;
  }
}
assert.ok(hasMainWorldBridge, "expected document_start MAIN-world page-bridge.js");

// 2. Service worker Side Panel behavior check (catch Icon typo).
const swText = fs.readFileSync(path.join(extDir, manifest.background.service_worker), "utf8");
assert.ok(swText.includes("openPanelOnActionClick: true"), "service worker must set openPanelOnActionClick: true");
assert.ok(!swText.includes("openPanelOnActionIconClick"), "invalid openPanelOnActionIconClick property found");

// 3. Zero RPC interception check on content scripts.
for (const rel of ["content/page-bridge.js", "content/content.js", "content/gemini-mirror.js"]) {
  const code = fs.readFileSync(path.join(extDir, rel), "utf8");
  assert.ok(!/window\.fetch\s*=/.test(code), `${rel} must not patch window.fetch`);
  assert.ok(!/XMLHttpRequest\.prototype/.test(code), `${rel} must not patch XMLHttpRequest.prototype`);
  assert.ok(!/BardChatUi/.test(code), `${rel} must not inspect Gemini RPC endpoints`);
}

// 4. Encoding (UTF-8 no BOM, LF) and MV3 CSP safety across text files.
function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const abs = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(abs));
    else out.push(abs);
  }
  return out;
}

const i18n = require("../shared/i18n.js");
const textExts = new Set([".js", ".mjs", ".html", ".css", ".json", ".md"]);
for (const abs of walk(extDir)) {
  const ext = path.extname(abs);
  if (!textExts.has(ext)) continue;
  const rel = path.relative(extDir, abs);
  const buf = fs.readFileSync(abs);
  assert.ok(
    !(buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf),
    `${rel} must not have UTF-8 BOM`,
  );
  const text = buf.toString("utf8");
  assert.ok(!text.includes("\r\n"), `${rel} must use LF line endings`);

  if (ext === ".html") {
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(text), `${rel} contains inline <script>`);
    assert.ok(!/\son[a-z]+\s*=/i.test(text), `${rel} contains inline event handler`);
    assert.ok(!/\sstyle\s*=/i.test(text), `${rel} contains inline style attribute`);
    for (const m of text.matchAll(/<script[^>]*\bsrc="([^"]+)"/gi)) {
      const target = path.resolve(path.dirname(abs), m[1]);
      assert.ok(fs.existsSync(target), `${rel} references missing script ${m[1]}`);
    }
    for (const m of text.matchAll(/<link[^>]*\bhref="([^"]+)"/gi)) {
      const target = path.resolve(path.dirname(abs), m[1]);
      assert.ok(fs.existsSync(target), `${rel} references missing asset ${m[1]}`);
    }
    for (const m of text.matchAll(/\bdata-i18n="([^"]+)"/g)) {
      const key = m[1];
      assert.ok(Object.prototype.hasOwnProperty.call(i18n.MESSAGES["zh-CN"], key), `missing zh-CN i18n key: ${key}`);
      assert.ok(Object.prototype.hasOwnProperty.call(i18n.MESSAGES.en, key), `missing en i18n key: ${key}`);
    }
  }
  if ((ext === ".js" || ext === ".mjs") && !rel.startsWith(`test${path.sep}`)) {
    assert.ok(!/\beval\s*\(/.test(text), `${rel} must not call eval()`);
    assert.ok(!/\bnew\s+Function\s*\(/.test(text), `${rel} must not call new Function()`);
    assert.ok(!/\.innerHTML\s*=/.test(text), `${rel} must not assign innerHTML`);
    assert.ok(!/\.then\s*\(/.test(text), `${rel} should use async/await instead of .then()`);
  }
}

// 5. Zero-drift cross-check against github.com/dervgen/graft-common/toolspec/catalog*.go.
function resolveGraftCommonDir() {
  const envDir = (process.env.GRAFT_COMMON_DIR || "").trim();
  if (envDir) {
    const resolved = path.resolve(envDir);
    assert.ok(
      fs.existsSync(path.join(resolved, "protocol/tools.json")),
      `GRAFT_COMMON_DIR (${resolved}) does not contain protocol/tools.json`,
    );
    return resolved;
  }
  try {
    const fromGo = execFileSync(
      "go",
      ["list", "-m", "-f", "{{.Dir}}", "github.com/dervgen/graft-common"],
      { cwd: repoRoot, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    ).trim();
    if (fromGo && fs.existsSync(path.join(fromGo, "protocol/tools.json"))) {
      return fromGo;
    }
  } catch {
    // Offline fallback below when go module cache is unavailable.
  }
  const siblingDir = path.resolve(repoRoot, "../graft-common");
  if (fs.existsSync(path.join(siblingDir, "protocol/tools.json"))) {
    return siblingDir;
  }
  assert.fail(
    "failed to resolve github.com/dervgen/graft-common via GRAFT_COMMON_DIR, go list -m, or ../graft-common",
  );
}

const commonDir = resolveGraftCommonDir();
const toolspecDir = path.join(commonDir, "toolspec");
const catalogFiles = fs
  .readdirSync(toolspecDir)
  .filter((name) => /^catalog.*\.go$/.test(name) && !name.endsWith("_test.go") && !name.endsWith("_policy.go"))
  .sort();
assert.ok(catalogFiles.length > 0, "no toolspec/catalog*.go files found");
const catalogText = catalogFiles
  .map((name) => fs.readFileSync(path.join(toolspecDir, name), "utf8"))
  .join("\n");
const activeCatalogText = catalogText
  .replace(/func Legacy\w+Catalog\(\)[\s\S]*?\n\}/g, "");
const catalogTools = new Map();
const nameLines = [...activeCatalogText.matchAll(/^\s*Name:\s*"([^"]+)"/gm)];
for (let i = 0; i < nameLines.length; i += 1) {
  const start = nameLines[i].index ?? 0;
  const end = i + 1 < nameLines.length ? (nameLines[i + 1].index ?? activeCatalogText.length) : activeCatalogText.length;
  const block = activeCatalogText.slice(start, end);
  const titleMatch = block.match(/(?:Title:\s*"([^"]+)"|(?:readOnly|destructive|safeExec)(?:ToolAnnotations|Ann)\("([^"]+)"\))/);
  assert.ok(titleMatch, `catalog.go entry ${nameLines[i][1]} is missing Title/Annotations`);
  catalogTools.set(nameLines[i][1], titleMatch[1] || titleMatch[2]);
}
assert.equal(catalogTools.size, nameLines.length);

const { AGENT_TOOLS, TOOLS, ALL_STATIC_TOOLS } = require("../shared/tools.js");
assert.equal(
  AGENT_TOOLS.length,
  catalogTools.size,
  `agent tool count mismatch: extension has ${AGENT_TOOLS.length}, catalog.go has ${catalogTools.size}`,
);
for (const tool of AGENT_TOOLS) {
  assert.ok(catalogTools.has(tool.name), `extension agent tool ${tool.name} missing in catalog.go`);
  assert.equal(
    tool.title,
    catalogTools.get(tool.name),
    `title mismatch for ${tool.name}: "${tool.title}" !== "${catalogTools.get(tool.name)}"`,
  );
}

// 6. Zero-drift cross-check against protocol/tools.json SSOT (including risk tiers).
const toolsSSOT = JSON.parse(fs.readFileSync(path.join(commonDir, "protocol/tools.json"), "utf8"));
const ssotAgentTools = new Map(
  (toolsSSOT.active_tools || []).filter((t) => t.scope === "agent").map((t) => [t.name, t]),
);
assert.equal(
  AGENT_TOOLS.length,
  ssotAgentTools.size,
  `agent tool count mismatch: extension has ${AGENT_TOOLS.length}, protocol/tools.json has ${ssotAgentTools.size}`,
);
for (const tool of AGENT_TOOLS) {
  const ssot = ssotAgentTools.get(tool.name);
  assert.ok(ssot, `extension agent tool ${tool.name} missing in protocol/tools.json`);
  assert.equal(tool.title, ssot.title, `SSOT title mismatch for ${tool.name}`);
  assert.equal(tool.tier, ssot.default_tier, `SSOT default_tier mismatch for ${tool.name}`);
}

// 6b. Zero-drift 1:1 bijection check against graft-common/mcpscope/mapping.go (all 77 static tools).
const mcpscopeCatalog = fs.readFileSync(path.join(commonDir, "mcpscope/catalog.go"), "utf8");
const mcpscopeMapping = fs.readFileSync(path.join(commonDir, "mcpscope/mapping.go"), "utf8");
const scopeConstMap = new Map();
for (const m of mcpscopeCatalog.matchAll(/^\s*(tool[A-Za-z0-9_]+)\s*=\s*"([^"]+)"/gm)) {
  scopeConstMap.set(m[1], m[2]);
}
const mapBlockMatch = mcpscopeMapping.match(/var\s+staticToolScopes\s*=\s*map\[string\]toolScopeEntry\{([\s\S]*?)\n\}/);
assert.ok(mapBlockMatch, "failed to locate staticToolScopes in graft-common/mcpscope/mapping.go");
const mcpscopeTools = new Set();
for (const line of mapBlockMatch[1].split("\n")) {
  const stripped = line.replace(/\/\/.*$/, "").trim();
  if (!stripped) continue;
  const quoted = stripped.match(/^"([^"]+)"\s*:/);
  if (quoted) {
    mcpscopeTools.add(quoted[1]);
    continue;
  }
  const constRef = stripped.match(/^(tool[A-Za-z0-9_]+)\s*:/);
  if (constRef) {
    const resolved = scopeConstMap.get(constRef[1]);
    assert.ok(resolved, `unresolved mcpscope tool constant ${constRef[1]}`);
    mcpscopeTools.add(resolved);
  }
}
const extStaticSet = new Set(ALL_STATIC_TOOLS.map((t) => t.name));
assert.equal(
  extStaticSet.size,
  mcpscopeTools.size,
  `static tool set mismatch: extension has ${extStaticSet.size}, mcpscope/mapping.go has ${mcpscopeTools.size}`,
);
for (const name of mcpscopeTools) {
  assert.ok(extStaticSet.has(name), `mcpscope static tool ${name} missing from extensions/graft-web-plugin/shared/tools.js`);
}
for (const name of extStaticSet) {
  assert.ok(mcpscopeTools.has(name), `extension static tool ${name} missing from graft-common/mcpscope/mapping.go`);
}

// 7. Zero-drift cross-check for background/console-client.js against protocol/contract.json.
const contract = JSON.parse(fs.readFileSync(path.join(commonDir, "protocol/contract.json"), "utf8"));
const consoleClient = require("../background/console-client.js");
assert.equal(
  consoleClient.PROTOCOL_VERSION,
  contract.protocol_version,
  `console-client PROTOCOL_VERSION mismatch: ${consoleClient.PROTOCOL_VERSION} !== ${contract.protocol_version}`,
);
assert.deepEqual(
  { ...consoleClient.SANDBOX_RUN_CMD_TIER },
  contract.sandbox_tiers,
  "console-client SANDBOX_RUN_CMD_TIER drifted from protocol/contract.json",
);
const probeClient = consoleClient.createConsoleClient(async () => ({ ok: true, status: 200, text: async () => "{}" }));
assert.equal(typeof probeClient.rotateToken, "function", "console-client missing rotateToken");
assert.equal(typeof probeClient.connectPluginStream, "function", "console-client missing connectPluginStream");
for (const rtcFn of [
  "getRTCConfig",
  "createRTCSession",
  "connectRTCSessionEvents",
  "postRTCSessionSignal",
  "closeRTCSession",
]) {
  assert.equal(typeof probeClient[rtcFn], "function", `console-client missing ${rtcFn}`);
}

// 8. Static tr("...") keys in sidepanel/panel*.js and workbench/*.js exist in both locales.
for (const relJs of [
  "sidepanel/panel.js",
  "sidepanel/panel-render-tasks.js",
  "sidepanel/panel-render-policy.js",
  "sidepanel/panel-events.js",
  "workbench/workbench.js",
  "workbench/workbench-port.js",
  "workbench/workbench-render.js",
]) {
  const jsSrc = fs.readFileSync(path.join(extDir, relJs), "utf8");
  for (const m of jsSrc.matchAll(/\btr\(\s*"([a-zA-Z0-9_]+)"/g)) {
    const key = m[1];
    assert.ok(Object.prototype.hasOwnProperty.call(i18n.MESSAGES["zh-CN"], key), `${relJs} missing zh-CN i18n key: ${key}`);
    assert.ok(Object.prototype.hasOwnProperty.call(i18n.MESSAGES.en, key), `${relJs} missing en i18n key: ${key}`);
  }
}

console.log(`validate OK: ${AGENT_TOOLS.length} agent + ${TOOLS.length - AGENT_TOOLS.length} control/config (${ALL_STATIC_TOOLS.length} total static) tools synced with catalog.go, protocol/tools.json, mcpscope/mapping.go, contract.json + MV3 + i18n + zero-RPC + icons + LF verified.`);
