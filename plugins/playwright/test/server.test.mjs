import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  buildLaunchArgs,
  createPlaywrightServer,
  resolveViewportSpec,
  truncateUTF8,
  validatePerfArgs,
  validatePointerArgs,
} from "../server.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const serverPath = path.resolve(here, "../server.mjs");

function startServer(env = {}) {
  const child = spawn(process.execPath, [serverPath], {
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, ...env },
  });
  const rl = readline.createInterface({ input: child.stdout });
  const pending = new Map();
  rl.on("line", (line) => {
    const msg = JSON.parse(line);
    const resolve = pending.get(msg.id);
    if (resolve) {
      pending.delete(msg.id);
      resolve(msg);
    }
  });
  let nextId = 1;
  return {
    send(method, params) {
      const id = nextId++;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`timeout waiting for response to ${method}`));
        }, 5000);
        pending.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });
    },
    async close() {
      child.stdin.end();
      await new Promise((resolve) => child.once("exit", resolve));
      rl.close();
    },
  };
}

test("playwright stdio server handles initialize, tools/list, policy blocks, and unknown methods", async () => {
  const srv = startServer({ GRAFT_PLUGIN_CONFIG: JSON.stringify({ allow_hosts: ["127.0.0.1"] }) });
  try {
    const init = await srv.send("initialize", {});
    assert.equal(init.result.protocolVersion, "2025-03-26");
    assert.ok(init.result.capabilities.tools);

    const list = await srv.send("tools/list", {});
    const names = list.result.tools.map((t) => t.name);
    for (const want of [
      "navigate",
      "resize",
      "snapshot",
      "interact",
      "pointer",
      "keyboard",
      "inspect_element",
      "screenshot",
      "console",
      "network",
      "perf_metrics",
      "trace_session",
      "close",
    ]) {
      assert.ok(names.includes(want), `missing tool ${want}`);
    }
    assert.ok(!names.includes("auth_open"), "retired auth_open stub must not be advertised in tools/list");

    const blockedGemini = await srv.send("tools/call", {
      name: "navigate",
      arguments: { url: "https://gemini.google.com/app" },
    });
    assert.equal(blockedGemini.result.isError, true);
    assert.match(blockedGemini.result.content[0].text, /navigation blocked/i);

    const blockedIMDS = await srv.send("tools/call", {
      name: "navigate",
      arguments: { url: "http://169.254.169.254/latest/meta-data/" },
    });
    assert.equal(blockedIMDS.result.isError, true);

    const retiredAuth = await srv.send("tools/call", {
      name: "auth_open",
      arguments: { url: "http://127.0.0.1:8080/login" },
    });
    assert.equal(retiredAuth.result.isError, true);
    assert.match(retiredAuth.result.content[0].text, /unknown tool/i);

    const noPageInteract = await srv.send("tools/call", {
      name: "interact",
      arguments: { action: "fill", selector: "#pw", credential_ref: "MY_PASS" },
    });
    assert.equal(noPageInteract.result.isError, true);

    const consoleRes = await srv.send("tools/call", { name: "console", arguments: {} });
    assert.deepEqual(JSON.parse(consoleRes.result.content[0].text), { errors: [] });

    const closeRes = await srv.send("tools/call", { name: "close", arguments: {} });
    assert.equal(closeRes.result.content[0].text, "closed");

    const unknownTool = await srv.send("tools/call", { name: "does_not_exist", arguments: {} });
    assert.equal(unknownTool.result.isError, true);
    assert.match(unknownTool.result.content[0].text, /unknown tool/i);

    const unknownMethod = await srv.send("nope/method", {});
    assert.equal(unknownMethod.error.code, -32601);
  } finally {
    await srv.close();
  }
});

test("createPlaywrightServer covers navigate, redirect block, snapshot, interact, screenshot, console, and close with mocked browser", async () => {
  let currentURL = "about:blank";
  let routeHandler = null;
  let disconnectHandler = null;
  let connected = true;
  let nextGotoURL = null;
  let screenshotSize = 64;
  const pageEvents = {};
  const calls = [];
  const secretVal = "SUPER_SECRET_PASSWORD_99";

  const fakePage = {
    url: () => currentURL,
    title: async () => `Title ${secretVal}`,
    goto: async (u) => {
      calls.push(["goto", u]);
      currentURL = nextGotoURL || u;
      nextGotoURL = null;
    },
    on: (ev, fn) => {
      pageEvents[ev] = fn;
    },
    locator: (sel) => ({
      ariaSnapshot: async () => `- document: secret=${secretVal}`,
      click: async () => calls.push(["click", sel]),
      fill: async (v) => calls.push(["fill", sel, v]),
      selectOption: async (v) => calls.push(["select", sel, v]),
      press: async (v) => calls.push(["press", sel, v]),
      screenshot: async (opts) => {
        calls.push(["shot", sel, opts.type]);
        return Buffer.alloc(screenshotSize, 1);
      },
    }),
    screenshot: async (opts) => {
      calls.push(["shot", null, opts.type]);
      return Buffer.alloc(screenshotSize, 2);
    },
  };

  const fakeContext = {
    setDefaultTimeout: () => {},
    route: async (_glob, fn) => {
      routeHandler = fn;
    },
    newPage: async () => fakePage,
    close: async () => calls.push(["context.close"]),
  };

  const fakeBrowser = {
    isConnected: () => connected,
    on: (ev, fn) => {
      if (ev === "disconnected") disconnectHandler = fn;
    },
    newContext: async () => fakeContext,
    close: async () => calls.push(["browser.close"]),
  };

  const srv = createPlaywrightServer({
    policy: { allow_hosts: ["127.0.0.1"], allowed_credential_refs: ["DEMO_PASS"], max_image_bytes: 1024 },
    loadPlaywright: async () => ({ chromium: { launch: async () => fakeBrowser } }),
    env: { DEMO_PASS: secretVal, GRAFT_AGENT_TOKEN: "gagt1" + "_should_not_leak" },
  });

  // Navigate OK.
  const nav = await srv.handleToolCall("navigate", { url: "http://127.0.0.1:8080/app" });
  assert.equal(nav.isError, undefined);

  // Sub-request interceptor blocks disallowed origins.
  let routeAction = "";
  await routeHandler({
    request: () => ({ url: () => "https://gemini.google.com/secret" }),
    abort: async (r) => { routeAction = `abort:${r}`; },
    continue: async () => { routeAction = "continue"; },
  });
  assert.equal(routeAction, "abort:blockedbyclient");
  await routeHandler({
    request: () => ({ url: () => "http://127.0.0.1:8080/ok" }),
    abort: async () => { routeAction = "abort"; },
    continue: async () => { routeAction = "continue"; },
  });
  assert.equal(routeAction, "continue");

  // route.fetch redirect interceptor blocks forbidden 302 Location (case-insensitive) and disposes response.
  let disposed = 0;
  let redirAction = "";
  await routeHandler({
    request: () => ({ url: () => "http://127.0.0.1:8080/bounce" }),
    fetch: async () => ({
      status: () => 302,
      headers: () => ({ Location: "https://gemini.google.com/secret" }),
      dispose: async () => { disposed += 1; },
    }),
    fulfill: async () => { redirAction = "fulfill"; },
    abort: async (r) => { redirAction = `abort:${r}`; },
    continue: async () => { redirAction = "continue"; },
  });
  assert.equal(redirAction, "abort:blockedbyclient");
  assert.equal(disposed, 1);

  // Malformed Location aborts cleanly and still disposes response.
  await routeHandler({
    request: () => ({ url: () => "http://127.0.0.1:8080/bad-loc" }),
    fetch: async () => ({
      status: () => 302,
      headers: () => ({ location: "http://[::bad" }),
      dispose: async () => { disposed += 1; },
    }),
    fulfill: async () => { redirAction = "fulfill"; },
    abort: async (r) => { redirAction = `abort:${r}`; },
    continue: async () => { redirAction = "continue"; },
  });
  assert.equal(redirAction, "abort:blockedbyclient");
  assert.equal(disposed, 2);

  // Allowed redirect fulfills and disposes response.
  await routeHandler({
    request: () => ({ url: () => "http://127.0.0.1:8080/ok-redir" }),
    fetch: async () => ({
      status: () => 302,
      headers: () => ({ location: "/next" }),
      dispose: async () => { disposed += 1; },
    }),
    fulfill: async () => { redirAction = "fulfill"; },
    abort: async (r) => { redirAction = `abort:${r}`; },
    continue: async () => { redirAction = "continue"; },
  });
  assert.equal(redirAction, "fulfill");
  assert.equal(disposed, 3);

  // Interact: click, fill with credential_ref (and invalid/missing), select, press, bad selector/action.
  assert.equal((await srv.handleToolCall("interact", { action: "click", selector: "" })).isError, true);
  assert.equal((await srv.handleToolCall("interact", { action: "click", selector: "#go" })).content[0].text, "ok:click");
  assert.equal((await srv.handleToolCall("interact", { action: "fill", selector: "#pw", credential_ref: "bad-ref!" })).isError, true);
  assert.equal((await srv.handleToolCall("interact", { action: "fill", selector: "#pw", credential_ref: "GRAFT_AGENT_TOKEN" })).isError, true);
  assert.equal((await srv.handleToolCall("interact", { action: "fill", selector: "#pw", credential_ref: "GRAFT_PLAYWRIGHT_CRED_MISSING" })).isError, true);
  assert.equal((await srv.handleToolCall("interact", { action: "fill", selector: "#pw", credential_ref: "DEMO_PASS" })).content[0].text, "ok:fill");
  assert.equal((await srv.handleToolCall("interact", { action: "select", selector: "#role", value: "admin" })).content[0].text, "ok:select");
  assert.equal((await srv.handleToolCall("interact", { action: "press", selector: "#go", value: "Enter" })).content[0].text, "ok:press");
  assert.equal((await srv.handleToolCall("interact", { action: "unsupported_op", selector: "#go" })).isError, true);

  // Snapshot redacts injected secret.
  const snap = await srv.handleToolCall("snapshot", {});
  assert.ok(!snap.content[0].text.includes(secretVal));
  assert.match(snap.content[0].text, /REDACTED/i);

  // Console captures pageerror and error-level messages and redacts secrets.
  pageEvents.pageerror(new Error(`boom ${secretVal}`));
  pageEvents.console({ type: () => "log", text: () => "ignore me" });
  pageEvents.console({ type: () => "error", text: () => `err ${secretVal}` });
  const con = await srv.handleToolCall("console", {});
  const conErrors = JSON.parse(con.content[0].text).errors;
  assert.equal(conErrors.length, 5); // blocked request + blocked 302 + malformed Location + pageerror + console error
  assert.ok(conErrors.every((e) => !e.includes(secretVal)));

  // Screenshot returns base64 image within budget and rejects oversize.
  const shotOK = await srv.handleToolCall("screenshot", { type: "png", selector: "#app" });
  assert.equal(shotOK.content[1].type, "image");
  assert.equal(shotOK.content[1].mimeType, "image/png");
  assert.equal((await srv.handleToolCall("screenshot", { selector: "   " })).isError, true);
  screenshotSize = 2048;
  assert.equal((await srv.handleToolCall("screenshot", { type: "jpeg" })).isError, true);

  // Redirect to blocked host resets page to about:blank and returns error.
  nextGotoURL = "https://gemini.google.com/oops";
  const redir = await srv.handleToolCall("navigate", { url: "http://127.0.0.1:8080/redir" });
  assert.equal(redir.isError, true);
  assert.match(redir.content[0].text, /redirect/i);
  assert.equal(currentURL, "about:blank");

  // Disconnected browser resets state cleanly.
  connected = false;
  disconnectHandler();
  assert.equal((await srv.handleToolCall("snapshot", {})).isError, true);

  // Close succeeds cleanly even after disconnect.
  assert.equal((await srv.handleToolCall("close", {})).content[0].text, "closed");

  // UTF-8 safe truncation helper.
  const truncated = truncateUTF8("界界界界", 7);
  assert.match(truncated, /snapshot truncated at 7 bytes/);
  assert.ok(!truncated.includes("\uFFFD"));
});

test("resolveAndValidateTargetURL blocks DNS rebinding to private and metadata IPs", async () => {
  const { resolveAndValidateTargetURL } = await import("../policy.mjs");
  const policy = { allowed_origins: ["https://rebind.example.com"] };
  const blocked = await resolveAndValidateTargetURL("https://rebind.example.com/a", policy, async () => [{ address: "169.254.169.254" }]);
  assert.equal(blocked.ok, false);
  assert.match(blocked.reason, /forbidden IP/i);
  const blockedRFC1918 = await resolveAndValidateTargetURL("https://rebind.example.com/a", policy, async () => [{ address: "10.0.0.5" }]);
  assert.equal(blockedRFC1918.ok, false);
  const allowed = await resolveAndValidateTargetURL("https://rebind.example.com/a", policy, async () => [{ address: "93.184.216.34" }]);
  assert.equal(allowed.ok, true);
});

test("createPinnedLookup and pinnedHttpFetch pin resolved IP and preserve Host header", async () => {
  const http = await import("node:http");
  const { createPinnedLookup, pinnedHttpFetch } = await import("../server.mjs");

  const lookupV4 = createPinnedLookup("93.184.216.34");
  const single = await new Promise((res, rej) => lookupV4("ignored.test", {}, (e, addr, fam) => (e ? rej(e) : res({ addr, fam }))));
  assert.deepEqual(single, { addr: "93.184.216.34", fam: 4 });
  const multi = await new Promise((res, rej) => lookupV4("ignored.test", { all: true }, (e, list) => (e ? rej(e) : res(list))));
  assert.deepEqual(multi, [{ address: "93.184.216.34", family: 4 }]);
  assert.throws(() => createPinnedLookup("not-an-ip"));

  let seenHost = "";
  const srv = http.createServer((req, res) => {
    seenHost = req.headers.host || "";
    res.writeHead(302, { Location: "/next", "Content-Type": "text/plain" });
    res.end("redirecting");
  });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  try {
    const { port } = srv.address();
    const res = await pinnedHttpFetch({
      url: `http://nonexistent.invalid:${port}/start`,
      method: "GET",
      headers: { "x-demo": "1", connection: "keep-alive" },
      pinnedIP: "127.0.0.1",
      timeoutMs: 5000,
    });
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, "/next");
    assert.equal(res.body.toString("utf8"), "redirecting");
    assert.equal(seenHost, `nonexistent.invalid:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("route handler uses pinnedFetch for DNS-resolved domains and never falls back to route.fetch", async () => {
  let routeHandler = null;
  const fakePage = {
    url: () => "https://pin.example.com/app",
    title: async () => "Pinned",
    goto: async () => {},
    on: () => {},
  };
  const fakeContext = {
    route: async (_pat, fn) => { routeHandler = fn; },
    newPage: async () => fakePage,
    close: async () => {},
  };
  const fakeBrowser = {
    isConnected: () => true,
    on: () => {},
    newContext: async () => fakeContext,
    close: async () => {},
  };
  let routeFetchCalls = 0;
  let pinnedArgs = null;
  let nextResp = { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from("ok") };

  const srv = createPlaywrightServer({
    policy: { allowed_origins: ["https://pin.example.com"] },
    loadPlaywright: async () => ({ chromium: { launch: async () => fakeBrowser } }),
    lookupAll: async () => [{ address: "93.184.216.34" }],
    pinnedFetch: async (args) => {
      pinnedArgs = args;
      return nextResp;
    },
  });

  const nav = await srv.handleToolCall("navigate", { url: "https://pin.example.com/app" });
  assert.equal(nav.isError, undefined);

  let fulfilled = null;
  let aborted = "";
  await routeHandler({
    request: () => ({ url: () => "https://pin.example.com/api", method: () => "GET", headers: () => ({}) }),
    fetch: async () => { routeFetchCalls += 1; throw new Error("route.fetch must not be called"); },
    fulfill: async (r) => { fulfilled = r; },
    abort: async (r) => { aborted = r; },
  });
  assert.equal(routeFetchCalls, 0);
  assert.equal(aborted, "");
  assert.equal(pinnedArgs.pinnedIP, "93.184.216.34");
  assert.equal(fulfilled.status, 200);

  // Forbidden redirect from pinned fetch aborts before fulfill.
  fulfilled = null;
  nextResp = { status: 302, headers: { location: "https://gemini.google.com/secret" }, body: Buffer.alloc(0) };
  await routeHandler({
    request: () => ({ url: () => "https://pin.example.com/bounce", method: () => "GET", headers: () => ({}) }),
    fetch: async () => { routeFetchCalls += 1; throw new Error("route.fetch must not be called"); },
    fulfill: async (r) => { fulfilled = r; },
    abort: async (r) => { aborted = r; },
  });
  assert.equal(routeFetchCalls, 0);
  assert.equal(fulfilled, null);
  assert.equal(aborted, "blockedbyclient");
});

test("resolveViewportSpec and non-reloading viewport switching on navigate, resize, and screenshot", async () => {
  assert.deepEqual(resolveViewportSpec({}), { ok: true, viewport: null });
  assert.deepEqual(resolveViewportSpec({ device: "desktop" }), { ok: true, viewport: { width: 1440, height: 900 } });
  assert.deepEqual(resolveViewportSpec({ device: "tablet" }), { ok: true, viewport: { width: 768, height: 1024 } });
  assert.deepEqual(resolveViewportSpec({ device: "mobile" }), { ok: true, viewport: { width: 390, height: 844 } });
  assert.deepEqual(resolveViewportSpec({ device: "mobile", viewport: { width: 1280, height: 720 } }), {
    ok: true,
    viewport: { width: 1280, height: 720 },
  });
  assert.equal(resolveViewportSpec({ device: "watch" }).ok, false);
  assert.equal(resolveViewportSpec({ viewport: [] }).ok, false);
  assert.equal(resolveViewportSpec({ viewport: { width: 200, height: 800 } }).ok, false);
  assert.equal(resolveViewportSpec({ viewport: { width: 1280, height: 3000 } }).ok, false);
  assert.equal(resolveViewportSpec({ viewport: { width: 800.5, height: 600 } }).ok, false);

  let currentURL = "about:blank";
  const events = [];
  const fakePage = {
    url: () => currentURL,
    title: async () => "Responsive UI",
    setViewportSize: async (vp) => {
      events.push(["viewport", vp.width, vp.height]);
    },
    goto: async (u) => {
      events.push(["goto", u]);
      currentURL = u;
    },
    on: () => {},
    screenshot: async () => {
      events.push(["screenshot"]);
      return Buffer.alloc(64, 1);
    },
  };
  const fakeContext = {
    route: async () => {},
    newPage: async () => fakePage,
    close: async () => {},
  };
  const fakeBrowser = {
    isConnected: () => true,
    on: () => {},
    newContext: async () => fakeContext,
    close: async () => {},
  };

  const srv = createPlaywrightServer({
    policy: { allow_hosts: ["127.0.0.1"] },
    loadPlaywright: async () => ({ chromium: { launch: async () => fakeBrowser } }),
  });

  // resize before navigate must fail closed without an active page.
  assert.equal((await srv.handleToolCall("resize", { device: "mobile" })).isError, true);

  // Invalid viewport on navigate rejected before goto.
  assert.equal((await srv.handleToolCall("navigate", { url: "http://127.0.0.1:8080/ui", device: "invalid" })).isError, true);
  assert.equal(events.length, 0);

  // Navigate with desktop preset sets viewport then navigates.
  const nav = await srv.handleToolCall("navigate", { url: "http://127.0.0.1:8080/ui", device: "desktop" });
  assert.equal(nav.isError, undefined);
  assert.deepEqual(JSON.parse(nav.content[0].text).viewport, { width: 1440, height: 900 });

  // In-place resize to mobile does not reload (no second goto).
  assert.equal((await srv.handleToolCall("resize", {})).isError, true);
  const resized = await srv.handleToolCall("resize", { device: "mobile" });
  assert.equal(resized.isError, undefined);
  assert.deepEqual(JSON.parse(resized.content[0].text), { viewport: { width: 390, height: 844 } });

  // Screenshot with explicit viewport resizes in place before capture without goto.
  const shot = await srv.handleToolCall("screenshot", { type: "jpeg", viewport: { width: 1024, height: 768 } });
  assert.equal(shot.isError, undefined);
  assert.deepEqual(events, [
    ["viewport", 1440, 900],
    ["goto", "http://127.0.0.1:8080/ui"],
    ["viewport", 390, 844],
    ["viewport", 1024, 768],
    ["screenshot"],
  ]);
});

test("pointer, keyboard, inspect_element, console warnings, network, perf_metrics, and trace_session work with bounded guards", async () => {
  assert.deepEqual(buildLaunchArgs({ enable_webgpu: true, software_gpu: true }), [
    "--enable-unsafe-webgpu",
    "--ignore-gpu-blocklist",
    "--use-gl=angle",
    "--use-angle=swiftshader",
    "--enable-webgl",
  ]);
  assert.equal(validatePointerArgs({ action: "drag", steps: 100 }).ok, false);
  assert.equal(validatePointerArgs({ action: "drag", steps: 60, delay_ms: 100 }).ok, true);
  assert.equal(validatePointerArgs({ action: "wheel", delta_y: 99999 }).ok, false);
  assert.equal(validatePerfArgs({ sample_ms: 5000 }).ok, false);

  const traceDir = await fs.mkdtemp(path.join(os.tmpdir(), "graft-pw-trace-"));
  const ops = [];
  const listeners = {};
  let launchOptsSeen = null;
  let contextOptsSeen = null;

  const fakePage = {
    url: () => "http://127.0.0.1:5173/?page=studio",
    title: async () => "Studio",
    goto: async () => {},
    on: (ev, fn) => {
      if (!listeners[ev]) listeners[ev] = [];
      listeners[ev].push(fn);
    },
    locator: (sel) => ({
      boundingBox: async () => ({ x: 100, y: 50, width: 800, height: 600 }),
      hover: async (o) => ops.push(["hover", sel, o || null]),
      dblclick: async (o) => ops.push(["dblclick", sel, o || null]),
      click: async (o) => ops.push(["click", sel, o || null]),
    }),
    mouse: {
      move: async (x, y) => ops.push(["mouse.move", Math.round(x), Math.round(y)]),
      down: async (o) => ops.push(["mouse.down", o?.button]),
      up: async (o) => ops.push(["mouse.up", o?.button]),
      wheel: async (dx, dy) => ops.push(["mouse.wheel", dx, dy]),
      click: async (x, y, o) => ops.push(["mouse.click", x, y, o?.button]),
      dblclick: async (x, y, o) => ops.push(["mouse.dblclick", x, y, o?.button]),
    },
    keyboard: {
      down: async (k) => ops.push(["key.down", k]),
      up: async (k) => ops.push(["key.up", k]),
      press: async (k) => ops.push(["key.press", k]),
      type: async (t) => ops.push(["key.type", t]),
    },
    evaluate: async (_fn, arg) => {
      if (typeof arg === "string") return { dispatched: true, targetTag: "input", targetId: "search" };
      if (arg && "sampleMs" in arg) return { sampleMs: arg.sampleMs, fps: 60, frameCount: 30, domNodes: 120, canvas: { found: true, likelyBlank: false } };
      return { viewport: { innerWidth: 1280, innerHeight: 800, devicePixelRatio: 1.5 }, hitStack: [{ tag: "canvas" }], canvases: [{ tag: "canvas" }] };
    },
    screenshot: async (opts) => {
      ops.push(["screenshot", opts.clip || null]);
      return Buffer.alloc(32, 3);
    },
  };

  const fakeContext = {
    route: async () => {},
    newPage: async () => fakePage,
    tracing: {
      start: async (o) => ops.push(["trace.start", o]),
      stop: async ({ path: outPath }) => {
        ops.push(["trace.stop", path.basename(outPath)]);
        await fs.writeFile(outPath, Buffer.alloc(64, 7));
      },
    },
    close: async () => {},
  };

  const fakeBrowser = {
    isConnected: () => true,
    on: () => {},
    newContext: async (o) => {
      contextOptsSeen = o;
      return fakeContext;
    },
    close: async () => {},
  };

  const srv = createPlaywrightServer({
    policy: {
      headless: false,
      enable_webgpu: true,
      device_scale_factor: 1.5,
      trace_dir: traceDir,
      trace_max_files: 2,
    },
    loadPlaywright: async () => ({
      chromium: {
        launch: async (o) => {
          launchOptsSeen = o;
          return fakeBrowser;
        },
      },
    }),
  });

  try {
    const nav = await srv.handleToolCall("navigate", { url: "http://127.0.0.1:5173/?page=studio" });
    assert.equal(nav.isError, undefined);
    assert.equal(launchOptsSeen.headless, false);
    assert.ok(launchOptsSeen.args.includes("--enable-unsafe-webgpu"));
    assert.equal(contextOptsSeen.deviceScaleFactor, 1.5);

    // Drag across canvas with Alt modifier and normalized coordinates.
    const dragRes = await srv.handleToolCall("pointer", {
      action: "drag",
      from: { selector: "canvas", rx: 0.5, ry: 0.5 },
      to: { selector: "canvas", rx: 0.75, ry: 0.5 },
      button: "middle",
      modifiers: ["Alt"],
      steps: 2,
    });
    assert.equal(dragRes.isError, undefined);
    const dragOut = JSON.parse(dragRes.content[0].text);
    assert.deepEqual(dragOut.from, { x: 500, y: 350 });
    assert.deepEqual(dragOut.to, { x: 700, y: 350 });
    assert.ok(ops.some((o) => o[0] === "key.down" && o[1] === "Alt"));
    assert.ok(ops.some((o) => o[0] === "key.up" && o[1] === "Alt"));
    assert.ok(ops.some((o) => o[0] === "mouse.down" && o[1] === "middle"));

    // Wheel zoom.
    const wheelRes = await srv.handleToolCall("pointer", { action: "wheel", point: { x: 500, y: 350 }, delta_y: -120 });
    assert.equal(wheelRes.isError, undefined);

    // Keyboard & IME compose.
    const kbRes = await srv.handleToolCall("keyboard", { action: "press", key: "z", modifiers: ["Control"] });
    assert.equal(kbRes.isError, undefined);
    const imeRes = await srv.handleToolCall("keyboard", { action: "ime_compose", text: "测试" });
    assert.equal(imeRes.isError, undefined);
    assert.equal(JSON.parse(imeRes.content[0].text).dispatched, true);

    // Console warning classification + network failure redaction.
    for (const fn of listeners.console || []) {
      fn({ type: () => "warning", text: () => "WebGPU GPUValidationError: texture format mismatch" });
      fn({ type: () => "error", text: () => "Uncaught TypeError: null" });
    }
    const conWarn = await srv.handleToolCall("console", { include_warnings: true });
    const conDoc = JSON.parse(conWarn.content[0].text);
    assert.equal(conDoc.entries.length, 2);
    assert.equal(conDoc.entries[0].category, "webgpu");

    const fakeReq = { url: () => "http://127.0.0.1:8086/api/mesh?token=topsecret999", method: () => "POST" };
    for (const fn of listeners.request || []) fn(fakeReq);
    for (const fn of listeners.response || []) fn({ request: () => fakeReq, status: () => 503, url: fakeReq.url });
    const netRes = await srv.handleToolCall("network", { failed_only: true });
    const netDoc = JSON.parse(netRes.content[0].text);
    assert.equal(netDoc.count, 1);
    assert.equal(netDoc.entries[0].status, 503);
    assert.equal(netDoc.entries[0].url.includes("topsecret999"), false);

    // Inspect element + perf metrics + clipped screenshot.
    const inspRes = await srv.handleToolCall("inspect_element", { selector: "canvas" });
    assert.equal(inspRes.isError, undefined);
    const perfRes = await srv.handleToolCall("perf_metrics", { sample_ms: 200, canvas_selector: "canvas" });
    assert.equal(JSON.parse(perfRes.content[0].text).fps, 60);
    const clipShot = await srv.handleToolCall("screenshot", { clip: { x: 10, y: 20, width: 100, height: 80 } });
    assert.equal(clipShot.isError, undefined);

    // Trace session start -> stop writes artifact.
    assert.equal((await srv.handleToolCall("trace_session", { action: "start", name: "gizmo-repro" })).isError, undefined);
    const stopRes = await srv.handleToolCall("trace_session", { action: "stop" });
    assert.equal(stopRes.isError, undefined);
    assert.equal(JSON.parse(stopRes.content[0].text).bytes, 64);
  } finally {
    await fs.rm(traceDir, { recursive: true, force: true });
  }
});

test("cdp_endpoint attach enforces loopback-only, skips forbidden tabs, and disconnects without closing host context", async () => {
  // Non-loopback CDP endpoint rejected fail-closed.
  const badSrv = createPlaywrightServer({
    policy: { cdp_endpoint: "http://10.0.0.9:9222" },
    loadPlaywright: async () => ({ chromium: { connectOverCDP: async () => { throw new Error("must not connect"); } } }),
  });
  const badRes = await badSrv.handleToolCall("snapshot", {});
  assert.equal(badRes.isError, true);
  assert.match(badRes.content[0].text, /cdp_endpoint blocked/i);

  let hostContextClosed = false;
  let cdpDisconnected = false;
  let connectedURL = "";

  const geminiTab = { url: () => "https://gemini.google.com/app", on: () => {} };
  const localAppTab = {
    url: () => "http://127.0.0.1:5173/?page=studio",
    on: () => {},
    locator: () => ({ ariaSnapshot: async () => "- main: Studio Viewport" }),
  };
  const fakeContext = {
    pages: () => [geminiTab, localAppTab],
    close: async () => { hostContextClosed = true; },
  };
  const fakeBrowser = {
    isConnected: () => true,
    on: () => {},
    contexts: () => [fakeContext],
    close: async () => { cdpDisconnected = true; },
  };

  const okSrv = createPlaywrightServer({
    policy: { cdp_endpoint: "http://127.0.0.1:9222" },
    loadPlaywright: async () => ({
      chromium: {
        connectOverCDP: async (u) => {
          connectedURL = u;
          return fakeBrowser;
        },
      },
    }),
  });

  // Auto-attaches without reloading via navigate, skipping gemini.google.com tab.
  const snap = await okSrv.handleToolCall("snapshot", {});
  assert.equal(snap.isError, undefined);
  assert.equal(connectedURL, "http://127.0.0.1:9222");
  assert.match(snap.content[0].text, /Studio Viewport/);

  await okSrv.handleToolCall("close", {});
  assert.equal(cdpDisconnected, true);
  assert.equal(hostContextClosed, false);
});

test("trace_session status resolves default trace_dir without explicit policy.trace_dir", async () => {
  const srv = createPlaywrightServer({ policy: {}, env: {} });
  const res = await srv.handleToolCall("trace_session", { action: "status" });
  assert.equal(res.isError, undefined);
  const parsed = JSON.parse(res.content[0].text);
  assert.equal(parsed.active, false);
  assert.match(parsed.trace_dir, /artifacts[\\/]playwright-traces$/);
  assert.equal(/plugins[\\/]artifacts/.test(parsed.trace_dir), false);
});
