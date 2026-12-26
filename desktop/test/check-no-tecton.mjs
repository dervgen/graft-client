import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");

function walkFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}

// 1. Assert zero @dervgen/tecton-* dependency anywhere in desktop/.
const pkg = JSON.parse(fs.readFileSync(path.join(desktopDir, "package.json"), "utf8"));
const allDeps = { ...pkg.dependencies, ...pkg.devDependencies };
for (const name of Object.keys(allDeps)) {
  assert.ok(!name.includes("tecton"), `desktop/ must not depend on Tecton (${name})`);
}

// 2. Assert Electron hardening flags & renderer CSP isolation.
const mainTS = fs.readFileSync(path.join(desktopDir, "electron/main.ts"), "utf8");
const bridgeTS = fs.readFileSync(path.join(desktopDir, "electron/daemon-bridge.ts"), "utf8");
assert.ok(mainTS.includes("contextIsolation: true"), "contextIsolation must be true");
assert.ok(mainTS.includes("nodeIntegration: false"), "nodeIntegration must be false");
assert.ok(mainTS.includes("sandbox: true"), "sandbox must be true");
assert.ok(mainTS.includes("127.0.0.1:0"), "ui-api must bind loopback only");
assert.ok(!mainTS.includes("0.0.0.0") && !bridgeTS.includes("0.0.0.0"), "desktop must never bind 0.0.0.0");

const indexHTML = fs.readFileSync(path.join(desktopDir, "index.html"), "utf8");
assert.ok(indexHTML.includes("connect-src 'none'"), "renderer CSP must forbid direct network calls");

// 3. Assert no Tecton imports or dangerouslySetInnerHTML anywhere under src/ or electron/ (recursively).
for (const sub of ["src", "electron"]) {
  for (const full of walkFiles(path.join(desktopDir, sub))) {
    if (!/\.(ts|tsx|js|mjs|css|html)$/.test(full)) continue;
    const rel = path.relative(desktopDir, full).replaceAll(path.sep, "/");
    const content = fs.readFileSync(full, "utf8");
    assert.ok(!content.includes("@dervgen/tecton"), `${rel} must not import @dervgen/tecton`);
    assert.ok(!content.includes("dangerouslySetInnerHTML"), `${rel} must not use dangerouslySetInnerHTML`);
  }
}

console.log("desktop-check OK: zero Tecton, hardened Electron + CSP verified (recursive).");
