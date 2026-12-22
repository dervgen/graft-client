import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createPlaywrightServer, truncateUTF8 } from "../server.mjs";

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
    for (const want of ["navigate", "snapshot", "interact", "screenshot", "console", "auth_open", "close"]) {
      assert.ok(names.includes(want), `missing tool ${want}`);
    }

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

    const blockedAuth = await srv.send("tools/call", {
      name: "auth_open",
      arguments: { url: "https://gemini.google.com" },
    });
    assert.equal(blockedAuth.result.isError, true);
    assert.match(blockedAuth.result.content[0].text, /auth_open blocked/i);

    const confirmAuth = await srv.send("tools/call", {
      name: "auth_open",
      arguments: { url: "http://127.0.0.1:8080/login" },
    });
    assert.equal(confirmAuth.result.isError, true);
    assert.match(confirmAuth.result.content[0].text, /interactive desktop confirmation/i);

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
  assert.equal((await srv.handleToolCall("interact", { action: "hover", selector: "#go" })).isError, true);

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
