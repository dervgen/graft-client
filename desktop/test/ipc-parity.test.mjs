import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");
const repoRoot = path.resolve(desktopDir, "..");

function readElectronSources() {
  const electronDir = path.join(desktopDir, "electron");
  return fs
    .readdirSync(electronDir)
    .filter((f) => f.endsWith(".ts") && f !== "preload.ts")
    .sort()
    .map((f) => fs.readFileSync(path.join(electronDir, f), "utf8"))
    .join("\n");
}

test("every IPC route in electron main modules matches a registered LocalAPIServer route", () => {
  const electronTS = readElectronSources();
  const goAPI = fs.readFileSync(path.join(repoRoot, "internal/agent/local_api.go"), "utf8");

  const registered = new Set();
  for (const m of goAPI.matchAll(/mux\.HandleFunc\("(GET|POST|PUT|PATCH|DELETE)\s+(\/local\/v1\/[^"]+)"/g)) {
    const normalized = m[2].replaceAll(/\{[^}]+\}/g, ":param");
    registered.add(`${m[1]} ${normalized}`);
  }
  assert.ok(registered.has("POST /local/v1/shutdown"), "local_api.go must register POST /local/v1/shutdown");
  assert.ok(registered.has("GET /local/v1/sandbox/status"), "local_api.go must register GET /local/v1/sandbox/status");
  assert.ok(registered.has("GET /local/v1/sandbox/workspaces"), "local_api.go must register GET /local/v1/sandbox/workspaces");
  assert.ok(registered.has("POST /local/v1/sandbox/cleanup"), "local_api.go must register POST /local/v1/sandbox/cleanup");
  assert.ok(registered.has("PATCH /local/v1/sandbox/limits"), "local_api.go must register PATCH /local/v1/sandbox/limits");
  assert.ok(registered.has("GET /local/v1/sessions"), "local_api.go must register GET /local/v1/sessions");
  assert.ok(registered.has("GET /local/v1/commands"), "local_api.go must register GET /local/v1/commands");
  assert.ok(registered.has("GET /local/v1/files"), "local_api.go must register GET /local/v1/files");
  assert.ok(registered.has("GET /local/v1/prs"), "local_api.go must register GET /local/v1/prs");
  assert.ok(registered.has("POST /local/v1/pair/start"), "local_api.go must register POST /local/v1/pair/start");
  assert.ok(registered.has("POST /local/v1/pair/auth-key"), "local_api.go must register POST /local/v1/pair/auth-key");
  assert.ok(registered.has("GET /local/v1/pair/status"), "local_api.go must register GET /local/v1/pair/status");
  assert.ok(registered.has("POST /local/v1/pair/cancel"), "local_api.go must register POST /local/v1/pair/cancel");
  assert.ok(registered.has("POST /local/v1/auth/rotate"), "local_api.go must register POST /local/v1/auth/rotate");
  assert.ok(registered.has("POST /local/v1/logout"), "local_api.go must register POST /local/v1/logout");
  assert.ok(registered.has("POST /local/v1/tunnel/start"), "local_api.go must register POST /local/v1/tunnel/start");
  assert.ok(registered.has("POST /local/v1/tunnel/stop"), "local_api.go must register POST /local/v1/tunnel/stop");

  const calls = [...electronTS.matchAll(/callLocalAPI\("(GET|POST|PUT|PATCH|DELETE)",\s*[`"'](\/local\/v1\/[^`"'\r\n]+)/g)];
  assert.ok(calls.length >= 15, `expected at least 15 local API calls in electron modules, found ${calls.length}`);
  for (const c of calls) {
    const method = c[1];
    const rawRoute = c[2].replace(/\$\{[^}]*\?.*$/, "").split("?")[0].trim();
    const normalized = rawRoute.replaceAll(/\$\{[^}]+\}/g, ":param");
    assert.ok(registered.has(`${method} ${normalized}`), `IPC route ${method} ${normalized} missing from local_api.go`);
  }

  assert.ok(electronTS.includes("/local/v1/shutdown"), "before-quit must invoke POST /local/v1/shutdown for WAL flush");
});

test("preload.ts exposes every ipcMain.handle channel in electron main modules", () => {
  const electronTS = readElectronSources();
  const preloadTS = fs.readFileSync(path.join(desktopDir, "electron/preload.ts"), "utf8");
  const handled = [...electronTS.matchAll(/(?:ipcMain\.handle|handleIPC)\(\s*"(graft:[^"]+)"/g)].map((m) => m[1]);
  assert.ok(handled.length >= 15, `expected >= 15 IPC handlers, found ${handled.length}`);
  for (const ch of handled) {
    assert.ok(preloadTS.includes(`"${ch}"`), `preload.ts must expose IPC channel ${ch}`);
  }
});

test("electron security hardening flags, shutdown cleanup, and audit table styles remain intact", () => {
  const mainTS = fs.readFileSync(path.join(desktopDir, "electron/main.ts"), "utf8");
  const bridgeTS = fs.readFileSync(path.join(desktopDir, "electron/daemon-bridge.ts"), "utf8");
  assert.ok(mainTS.includes("contextIsolation: true"));
  assert.ok(mainTS.includes("nodeIntegration: false"));
  assert.ok(mainTS.includes("sandbox: true"));
  assert.ok(mainTS.includes("proc.exitCode !== null"), "shutdownLocalAPI must guard already-exited child");
  assert.ok(bridgeTS.includes('localBaseURL = ""'), "clearConnectionState must clear localBaseURL");
  assert.ok(bridgeTS.includes('localToken = ""'), "clearConnectionState must clear localToken");

  const css = fs.readFileSync(path.join(desktopDir, "src/styles.css"), "utf8");
  assert.ok(css.includes(".table-wrap"), "styles.css must define .table-wrap for SQLite audit tables");
  assert.ok(css.includes(".data-table"), "styles.css must define .data-table for SQLite audit tables");
});
