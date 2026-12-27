import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(__dirname, "..");

// Load compiled CommonJS electron/security.js produced by `pnpm run build:electron`.
const securityPath = path.join(desktopDir, "dist-electron", "security.js");
const sec = require(securityPath);

test("resolveSafeDevServerURL rejects packaged builds and non-loopback origins", () => {
  assert.equal(sec.resolveSafeDevServerURL("http://127.0.0.1:5173", true), null);
  assert.equal(sec.resolveSafeDevServerURL("http://localhost:5173", true), null);
  assert.equal(sec.resolveSafeDevServerURL("https://evil.example.com", false), null);
  assert.equal(sec.resolveSafeDevServerURL("http://evil.example.com:5173", false), null);
  assert.equal(sec.resolveSafeDevServerURL("file:///etc/passwd", false), null);
  assert.equal(sec.resolveSafeDevServerURL("http://user:pass@127.0.0.1:5173", false), null);
  assert.equal(sec.resolveSafeDevServerURL("http://0x7f000001:5173", false), null);
  assert.equal(sec.resolveSafeDevServerURL("http://127.0.0.1:5173", false), "http://127.0.0.1:5173/");
  assert.equal(sec.resolveSafeDevServerURL("http://localhost:5173/settings", false), "http://localhost:5173/settings");
  assert.equal(sec.resolveSafeDevServerURL("http://[::1]:5173", false), "http://[::1]:5173/");
});

test("isAllowedIPCSenderURL permits file:// bundle and validated dev origin only", () => {
  assert.equal(sec.isAllowedIPCSenderURL("file:///app/dist/index.html", null), true);
  assert.equal(sec.isAllowedIPCSenderURL("http://127.0.0.1:5173/", "http://127.0.0.1:5173"), true);
  assert.equal(sec.isAllowedIPCSenderURL("http://127.0.0.1:5173/", null), false);
  assert.equal(sec.isAllowedIPCSenderURL("https://attacker.example/", "http://127.0.0.1:5173"), false);
  assert.equal(sec.isAllowedIPCSenderURL(undefined, null), false);
});

test("isValidDaemonSocketPath supports Windows Named Pipes and POSIX Unix sockets", () => {
  assert.equal(sec.isValidDaemonSocketPath("\\\\.\\pipe\\graft-agent-local", "win32"), true);
  assert.equal(sec.isValidDaemonSocketPath("\\\\.\\pipe\\..\\evil", "win32"), false);
  assert.equal(sec.isValidDaemonSocketPath("\\\\attacker\\pipe\\graft", "win32"), false);
  assert.equal(sec.isValidDaemonSocketPath("/tmp/graft-agent.sock", "win32"), false);
  assert.equal(sec.isValidDaemonSocketPath("/run/user/1000/graft-agent.sock", "linux"), true);
  assert.equal(sec.isValidDaemonSocketPath("relative/graft.sock", "linux"), false);
  assert.equal(sec.isValidDaemonSocketPath("/tmp/../etc/passwd", "linux"), false);
});

test("parseLoopbackOrigin and isSafeExternalURL reject smuggling and control chars", () => {
  assert.equal(sec.parseLoopbackOrigin("127.0.0.1:8790"), "http://127.0.0.1:8790");
  assert.equal(sec.parseLoopbackOrigin("[::1]:8790"), "http://[::1]:8790");
  assert.equal(sec.parseLoopbackOrigin("0x7f000001:8790"), null);
  assert.equal(sec.parseLoopbackOrigin("127.0.0.1:8790/evil"), null);
  assert.equal(sec.isSafeExternalURL("https://graft.somlab.top/docs"), "https://graft.somlab.top/docs");
  assert.equal(sec.isSafeExternalURL("http://127.0.0.1:8790/pair"), "http://127.0.0.1:8790/pair");
  assert.equal(sec.isSafeExternalURL("http://example.com/phish"), null);
  assert.equal(sec.isSafeExternalURL("javascript:alert(1)"), null);
});

test("electron main modules enforce packaged dev-URL gate, IPC sender check, and fetch timeout", () => {
  const mainTS = fs.readFileSync(path.join(desktopDir, "electron", "main.ts"), "utf8");
  const bridgeTS = fs.readFileSync(path.join(desktopDir, "electron", "daemon-bridge.ts"), "utf8");
  const ipcTS = fs.readFileSync(path.join(desktopDir, "electron", "ipc-handlers.ts"), "utf8");
  assert.ok(mainTS.includes("resolveSafeDevServerURL(process.env.VITE_DEV_SERVER_URL, app.isPackaged)"));
  assert.ok(ipcTS.includes("assertAuthorizedIPC"));
  assert.ok(bridgeTS.includes("AbortSignal.timeout(15_000)"));
  assert.ok(bridgeTS.includes("isValidDaemonSocketPath(parsed.socket, process.platform)"));
  assert.ok(ipcTS.includes("validateWorkdirID(id)"));
  assert.ok(ipcTS.includes("validateWorktreeAlias(alias)"));
  assert.ok(ipcTS.includes("validatePruneScope(input?.scope)"));
});

test("validateWorkdirID, validateWorktreeAlias, and validatePruneScope enforce P1-11 bounds", () => {
  assert.equal(sec.validateWorkdirID("wd_abc123def456"), "wd_abc123def456");
  assert.throws(() => sec.validateWorkdirID(""));
  assert.throws(() => sec.validateWorkdirID("ws_123"));
  assert.throws(() => sec.validateWorkdirID("wd_../etc"));
  assert.throws(() => sec.validateWorkdirID(null));

  assert.equal(sec.validateWorktreeAlias("graft-client"), "graft-client");
  assert.equal(sec.validateWorktreeAlias("repo_v1.2"), "repo_v1.2");
  assert.throws(() => sec.validateWorktreeAlias(""));
  assert.throws(() => sec.validateWorktreeAlias(".."));
  assert.throws(() => sec.validateWorktreeAlias("a/b"));
  assert.throws(() => sec.validateWorktreeAlias("../escape"));

  assert.equal(sec.validatePruneScope(undefined), undefined);
  assert.equal(sec.validatePruneScope("expired"), "expired");
  assert.equal(sec.validatePruneScope("merged"), "merged");
  assert.equal(sec.validatePruneScope("clean"), "clean");
  assert.equal(sec.validatePruneScope("all"), "all");
  assert.throws(() => sec.validatePruneScope("nuclear"));
  assert.throws(() => sec.validatePruneScope(42));

  assert.equal(sec.validateSandboxWorkspaceID("ws_abc123"), "ws_abc123");
  assert.equal(sec.validateSandboxWorkspaceID("gl_xyz999"), "gl_xyz999");
  assert.equal(sec.validateSandboxWorkspaceID("wd_abc123def456"), "wd_abc123def456");
  assert.equal(sec.validateSandboxWorkspaceID("my-project_1"), "my-project_1");
  assert.throws(() => sec.validateSandboxWorkspaceID(""));
  assert.throws(() => sec.validateSandboxWorkspaceID("../escape"));
  assert.throws(() => sec.validateSandboxWorkspaceID("ws_../etc"));
  assert.throws(() => sec.validateSandboxWorkspaceID(null));

  assert.equal(sec.validateSandboxCleanupScope(undefined), undefined);
  assert.equal(sec.validateSandboxCleanupScope("auto"), "auto");
  assert.equal(sec.validateSandboxCleanupScope("merged"), "merged");
  assert.equal(sec.validateSandboxCleanupScope("orphans"), "orphans");
  assert.equal(sec.validateSandboxCleanupScope("explicit"), "explicit");
  assert.throws(() => sec.validateSandboxCleanupScope("destroy-everything"));
  assert.throws(() => sec.validateSandboxCleanupScope(123));
});
