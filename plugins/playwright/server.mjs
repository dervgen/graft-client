#!/usr/bin/env node
// Optional MCP stdio server for @graft-client/plugin-playwright.
// Loaded on demand by graft-agent PluginHost; keeps Go graft-agent zero-CGO and dependency-free.

import dns from "node:dns/promises";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  MAX_DEVICE_SCALE_FACTOR,
  MIN_DEVICE_SCALE_FACTOR,
  redactSensitiveText,
  resolveAndValidateTargetURL,
  sanitizeNetworkURL,
  validateCDPEndpoint,
  validateCDPPageURL,
  validateTargetURL,
} from "./policy.mjs";
import {
  DEFAULT_ACTION_TIMEOUT_MS,
  DEVICE_VIEWPORTS,
  MAX_CONSOLE_ENTRIES,
  MAX_NETWORK_ENTRIES,
  TOOL_SPECS,
  VIEWPORT_MAX_HEIGHT,
  VIEWPORT_MAX_WIDTH,
  VIEWPORT_MIN_HEIGHT,
  VIEWPORT_MIN_WIDTH,
  buildLaunchArgs,
  resolveViewportSpec,
  validateModifiers,
  validatePerfArgs,
  validatePointerArgs,
} from "./lib/schemas.mjs";
import {
  classifyConsoleCategory,
  createPinnedLookup,
  defaultTraceDir,
  errText,
  okText,
  parseConfigEnv,
  pinnedHttpFetch,
  resolveTraceMaxFiles,
  truncateUTF8,
} from "./lib/http_pin.mjs";
import { createToolCallHandler } from "./lib/tool_handlers.mjs";

export {
  DEVICE_VIEWPORTS,
  TOOL_SPECS,
  VIEWPORT_MAX_HEIGHT,
  VIEWPORT_MAX_WIDTH,
  VIEWPORT_MIN_HEIGHT,
  VIEWPORT_MIN_WIDTH,
  buildLaunchArgs,
  createPinnedLookup,
  pinnedHttpFetch,
  resolveViewportSpec,
  truncateUTF8,
  validateModifiers,
  validatePerfArgs,
  validatePointerArgs,
};

export function createPlaywrightServer({
  policy = parseConfigEnv(),
  loadPlaywright = () => import("playwright"),
  env = process.env,
  lookupAll = (h) => dns.lookup(h, { all: true }),
  pinnedFetch = pinnedHttpFetch,
} = {}) {
  const injectedSecrets = new Set();
  const consoleEntries = [];
  const networkEntries = [];
  const requestTimings = new WeakMap();
  const instrumentedPages = new WeakSet();
  let playwrightMod = null;
  let browser = null;
  const rt = {
    context: null,
    page: null,
    isCDPAttached: false,
    traceActive: false,
    traceStartedAt: 0,
    traceName: "",
  };

  function redact(txt) {
    return redactSensitiveText(txt, [...injectedSecrets]);
  }

  function pushConsoleEntry(level, msg) {
    const cleanText = redact(msg);
    const normLevel = level === "warn" ? "warning" : String(level || "error");
    consoleEntries.push({
      level: normLevel,
      text: cleanText,
      ts: Date.now(),
      category: classifyConsoleCategory(normLevel, cleanText),
    });
    if (consoleEntries.length > MAX_CONSOLE_ENTRIES) {
      consoleEntries.splice(0, consoleEntries.length - MAX_CONSOLE_ENTRIES);
    }
  }

  function pushConsoleError(msg) {
    pushConsoleEntry("error", msg);
  }

  function pushNetworkEntry(entry) {
    networkEntries.push(entry);
    if (networkEntries.length > MAX_NETWORK_ENTRIES) {
      networkEntries.splice(0, networkEntries.length - MAX_NETWORK_ENTRIES);
    }
  }

  function resetBrowserState() {
    rt.context = null;
    browser = null;
    rt.page = null;
    rt.isCDPAttached = false;
    rt.traceActive = false;
    rt.traceStartedAt = 0;
    rt.traceName = "";
    consoleEntries.length = 0;
    networkEntries.length = 0;
    injectedSecrets.clear();
  }

  function isBrowserConnected() {
    return Boolean(browser && (typeof browser.isConnected !== "function" || browser.isConnected()));
  }

  function validateActivePageURL(rawUrl) {
    return rt.isCDPAttached ? validateCDPPageURL(rawUrl, policy) : validateTargetURL(rawUrl, policy);
  }

  function instrumentPage(p) {
    if (!p || typeof p.on !== "function" || instrumentedPages.has(p)) return;
    instrumentedPages.add(p);
    p.on("pageerror", (err) => pushConsoleEntry("error", err?.message || String(err)));
    p.on("console", (msg) => {
      const t = typeof msg?.type === "function" ? msg.type() : "error";
      const text = typeof msg?.text === "function" ? msg.text() : String(msg || "");
      if (t === "error" || t === "warning" || t === "warn" || t === "log" || t === "info" || t === "debug") {
        pushConsoleEntry(t, text);
      }
    });
    p.on("request", (req) => {
      if (req && typeof req === "object") {
        requestTimings.set(req, Date.now());
      }
    });
    p.on("response", (res) => {
      try {
        const req = typeof res?.request === "function" ? res.request() : null;
        const started = req ? requestTimings.get(req) : undefined;
        const durationMs = started ? Math.max(0, Date.now() - started) : 0;
        const status = typeof res?.status === "function" ? res.status() : 0;
        const rawUrl = typeof res?.url === "function" ? res.url() : (typeof req?.url === "function" ? req.url() : "");
        const method = typeof req?.method === "function" ? req.method() : "GET";
        pushNetworkEntry({
          kind: "http",
          method,
          url: sanitizeNetworkURL(rawUrl, [...injectedSecrets]),
          status,
          failed: status >= 400,
          duration_ms: durationMs,
          ts: Date.now(),
        });
      } catch { /* ignore telemetry errors */ }
    });
    p.on("requestfailed", (req) => {
      try {
        const started = req ? requestTimings.get(req) : undefined;
        const durationMs = started ? Math.max(0, Date.now() - started) : 0;
        const rawUrl = typeof req?.url === "function" ? req.url() : "";
        const method = typeof req?.method === "function" ? req.method() : "GET";
        const failureText = typeof req?.failure === "function" ? (req.failure()?.errorText || "failed") : "failed";
        pushNetworkEntry({
          kind: "http",
          method,
          url: sanitizeNetworkURL(rawUrl, [...injectedSecrets]),
          status: 0,
          failed: true,
          error: redact(failureText),
          duration_ms: durationMs,
          ts: Date.now(),
        });
      } catch { /* ignore telemetry errors */ }
    });
    p.on("websocket", (ws) => {
      try {
        const wsUrl = sanitizeNetworkURL(typeof ws?.url === "function" ? ws.url() : "", [...injectedSecrets]);
        pushNetworkEntry({ kind: "ws", event: "open", url: wsUrl, failed: false, duration_ms: 0, ts: Date.now() });
        if (typeof ws?.on === "function") {
          ws.on("socketerror", (err) => {
            pushNetworkEntry({ kind: "ws", event: "error", url: wsUrl, failed: true, error: redact(String(err || "ws error")), duration_ms: 0, ts: Date.now() });
          });
          ws.on("close", () => {
            pushNetworkEntry({ kind: "ws", event: "close", url: wsUrl, failed: false, duration_ms: 0, ts: Date.now() });
          });
        }
      } catch { /* ignore telemetry errors */ }
    });
  }

  async function ensureActivePageAllowed() {
    if ((!rt.page || !isBrowserConnected()) && policy.cdp_endpoint) {
      try {
        await ensureBrowser();
      } catch (err) {
        return errText(redact(err?.message || String(err)));
      }
    }
    if (!rt.page || !isBrowserConnected()) {
      resetBrowserState();
      return errText("no active page; call navigate first");
    }
    const check = validateActivePageURL(rt.page.url());
    if (!check.ok) {
      return errText(`active page blocked: ${check.reason}`);
    }
    return null;
  }

  async function closeBrowser() {
    const oldContext = rt.context;
    const oldBrowser = browser;
    const wasCDP = rt.isCDPAttached;
    resetBrowserState();
    try {
      if (!wasCDP && oldContext) await oldContext.close();
    } catch { /* ignore shutdown errors */ }
    try {
      if (oldBrowser && typeof oldBrowser.close === "function") await oldBrowser.close();
    } catch { /* ignore shutdown errors */ }
  }

  async function ensurePlaywrightLoaded() {
    if (!playwrightMod) {
      try {
        playwrightMod = await loadPlaywright();
      } catch {
        const pluginDir = path.dirname(fileURLToPath(import.meta.url));
        throw new Error(`playwright package is not installed. Run \`npm install playwright && npx playwright install chromium\` inside ${pluginDir}.`);
      }
    }
  }

  async function ensureBrowser(forceHeadless = undefined) {
    if (policy.cdp_endpoint) {
      const cdpCheck = validateCDPEndpoint(policy.cdp_endpoint);
      if (!cdpCheck.ok) {
        throw new Error(`cdp_endpoint blocked: ${cdpCheck.reason}`);
      }
      await ensurePlaywrightLoaded();
      if (browser && !isBrowserConnected()) {
        resetBrowserState();
      }
      if (!browser) {
        if (typeof playwrightMod.chromium?.connectOverCDP !== "function") {
          throw new Error("playwright chromium.connectOverCDP is unavailable");
        }
        const connected = await playwrightMod.chromium.connectOverCDP(cdpCheck.url);
        browser = connected;
        rt.isCDPAttached = true;
        if (typeof connected.on === "function") {
          connected.on("disconnected", () => {
            if (browser === connected) {
              resetBrowserState();
            }
          });
        }
      }
      const contexts = typeof browser.contexts === "function" ? browser.contexts() : [];
      if (!rt.context) {
        rt.context = contexts[0] || (typeof browser.newContext === "function" ? await browser.newContext() : null);
      }
      if (!rt.context) {
        throw new Error("no browser context available on CDP target");
      }
      if (!rt.page) {
        const pages = typeof rt.context.pages === "function" ? rt.context.pages() : [];
        let picked = null;
        for (const cand of pages) {
          const candUrl = typeof cand?.url === "function" ? cand.url() : "";
          if (candUrl && validateCDPPageURL(candUrl, policy).ok) {
            picked = cand;
            break;
          }
        }
        if (!picked) {
          for (const cand of pages) {
            const candUrl = typeof cand?.url === "function" ? cand.url() : "";
            if (!candUrl || candUrl === "about:blank") {
              picked = cand;
              break;
            }
          }
        }
        if (!picked && typeof rt.context.newPage === "function") {
          picked = await rt.context.newPage();
        }
        if (!picked) {
          throw new Error("no allowlisted page available on CDP target (all open tabs are blocked by plugin policy)");
        }
        rt.page = picked;
        instrumentPage(rt.page);
      }
      return rt.page;
    }

    await ensurePlaywrightLoaded();
    if (browser && !isBrowserConnected()) {
      resetBrowserState();
    }

    const headless = forceHeadless !== undefined ? Boolean(forceHeadless) : policy.headless !== false;
    if (!browser) {
      const launchOpts = { headless };
      const launchArgs = buildLaunchArgs(policy);
      if (launchArgs.length > 0) {
        launchOpts.args = launchArgs;
      }
      const launched = await playwrightMod.chromium.launch(launchOpts);
      browser = launched;
      rt.isCDPAttached = false;
      if (typeof launched.on === "function") {
        launched.on("disconnected", () => {
          if (browser === launched) {
            resetBrowserState();
          }
        });
      }
    }
    if (!rt.context) {
      const vp = policy.viewport || { width: 1280, height: 800 };
      const ctxOpts = {
        viewport: { width: vp.width || 1280, height: vp.height || 800 },
        acceptDownloads: false,
        serviceWorkers: "block",
      };
      const dsf = Number(policy.device_scale_factor);
      if (Number.isFinite(dsf) && dsf >= MIN_DEVICE_SCALE_FACTOR && dsf <= MAX_DEVICE_SCALE_FACTOR) {
        ctxOpts.deviceScaleFactor = dsf;
      }
      rt.context = await browser.newContext(ctxOpts);
      if (typeof rt.context.setDefaultTimeout === "function") {
        rt.context.setDefaultTimeout(DEFAULT_ACTION_TIMEOUT_MS);
      }
      await rt.context.route("**/*", async (route) => {
        const req = route.request();
        const reqUrl = req.url();
        const check = await resolveAndValidateTargetURL(reqUrl, policy, lookupAll);
        if (!check.ok) {
          pushConsoleError(`blocked request: ${check.reason}`);
          try {
            await route.abort("blockedbyclient");
          } catch { /* ignore closed page race */ }
          return;
        }
        try {
          const checkRedirectHop = async (status, hdrs) => {
            const locKey = Object.keys(hdrs || {}).find((k) => k.toLowerCase() === "location");
            const loc = locKey ? hdrs[locKey] : undefined;
            if (status >= 300 && status < 400 && typeof loc === "string" && loc.trim()) {
              let target;
              try {
                target = new URL(loc, reqUrl).toString();
              } catch {
                pushConsoleError("blocked malformed redirect location");
                await route.abort("blockedbyclient");
                return false;
              }
              const hopCheck = await resolveAndValidateTargetURL(target, policy, lookupAll);
              if (!hopCheck.ok) {
                pushConsoleError(`blocked redirect: ${hopCheck.reason}`);
                await route.abort("blockedbyclient");
                return false;
              }
            }
            return true;
          };

          // Pin outbound fetch to the already-validated resolved IP to close DNS rebinding TOCTOU.
          if (Array.isArray(check.resolvedIPs) && check.resolvedIPs.length > 0 && typeof route.fulfill === "function") {
            const res = await pinnedFetch({
              url: check.url,
              method: typeof req.method === "function" ? req.method() : "GET",
              headers: typeof req.headers === "function" ? req.headers() : {},
              body: typeof req.postDataBuffer === "function" ? req.postDataBuffer() : null,
              pinnedIP: check.resolvedIPs[0],
              timeoutMs: DEFAULT_ACTION_TIMEOUT_MS,
            });
            const hopOK = await checkRedirectHop(res.status, res.headers);
            if (!hopOK) return;
            await route.fulfill({
              status: res.status,
              headers: res.headers,
              body: res.body,
            });
            return;
          }

          if (typeof route.fetch === "function" && typeof route.fulfill === "function") {
            let resp;
            try {
              resp = await route.fetch({ maxRedirects: 0 });
              const hopOK = await checkRedirectHop(resp.status(), resp.headers?.() || {});
              if (!hopOK) return;
              await route.fulfill({ response: resp });
            } finally {
              if (resp && typeof resp.dispose === "function") {
                await resp.dispose().catch(() => {});
              }
            }
            return;
          }
          await route.continue();
        } catch (err) {
          pushConsoleError(`route handling failed: ${err?.message || String(err)}`);
          try {
            await route.abort("failed");
          } catch { /* ignore closed page race */ }
        }
      });
      rt.page = await rt.context.newPage();
      instrumentPage(rt.page);
    }
    return rt.page;
  }

  async function resolvePointTarget(target) {
    if (!target || typeof target !== "object" || Array.isArray(target)) {
      return { ok: false, reason: "point target must be an object with {x, y} or {selector, rx, ry}" };
    }
    if (typeof target.selector === "string" && target.selector.trim()) {
      const rx = target.rx === undefined ? 0.5 : Number(target.rx);
      const ry = target.ry === undefined ? 0.5 : Number(target.ry);
      if (!Number.isFinite(rx) || !Number.isFinite(ry) || rx < 0 || rx > 1 || ry < 0 || ry > 1) {
        return { ok: false, reason: "rx and ry must be numbers in [0, 1]" };
      }
      const loc = rt.page.locator(target.selector.trim());
      if (typeof loc?.boundingBox !== "function") {
        return { ok: false, reason: "locator.boundingBox is unavailable on active page" };
      }
      const box = await loc.boundingBox();
      if (!box || box.width <= 0 || box.height <= 0) {
        return { ok: false, reason: `element ${target.selector} has no visible bounding box` };
      }
      return {
        ok: true,
        x: Math.round((box.x + box.width * rx) * 100) / 100,
        y: Math.round((box.y + box.height * ry) * 100) / 100,
      };
    }
    const x = Number(target.x);
    const y = Number(target.y);
    if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || x > VIEWPORT_MAX_WIDTH || y > VIEWPORT_MAX_HEIGHT) {
      return { ok: false, reason: "point coordinates x/y must be finite non-negative numbers within viewport bounds" };
    }
    return { ok: true, x, y };
  }

  async function withHeldModifiers(modifiers, fn) {
    const held = [];
    try {
      for (const mod of modifiers) {
        if (typeof rt.page.keyboard?.down === "function") {
          await rt.page.keyboard.down(mod);
          held.push(mod);
        }
      }
      return await fn();
    } finally {
      for (let i = held.length - 1; i >= 0; i -= 1) {
        try {
          await rt.page.keyboard.up(held[i]);
        } catch { /* ignore release failure */ }
      }
    }
  }

  async function sleepMs(ms) {
    if (ms > 0) {
      await new Promise((resolve) => setTimeout(resolve, ms));
    }
  }

  async function pruneTraces(dir, maxFiles) {
    try {
      const names = await fs.readdir(dir);
      const zips = [];
      for (const name of names) {
        if (!name.endsWith(".zip")) continue;
        const full = path.join(dir, name);
        const st = await fs.stat(full).catch(() => null);
        if (st && st.isFile()) {
          zips.push({ full, mtimeMs: st.mtimeMs });
        }
      }
      zips.sort((a, b) => b.mtimeMs - a.mtimeMs);
      for (const old of zips.slice(maxFiles)) {
        await fs.unlink(old.full).catch(() => {});
      }
    } catch { /* ignore prune errors */ }
  }


  const handleToolCall = createToolCallHandler({
    policy,
    env,
    lookupAll,
    injectedSecrets,
    consoleEntries,
    networkEntries,
    rt,
    redact,
    validateActivePageURL,
    ensureActivePageAllowed,
    ensureBrowser,
    closeBrowser,
    isBrowserConnected,
    resolvePointTarget,
    withHeldModifiers,
    sleepMs,
    pruneTraces,
  });

  return { handleToolCall, closeBrowser, pushConsoleError, redact };
}

function runStdio() {
  const srv = createPlaywrightServer();
  let rpcQueue = Promise.resolve();
  const write = (obj) => {
    process.stdout.write(JSON.stringify(obj) + "\n");
  };

  async function processLine(line) {
    if (!line.trim()) return;
    let req;
    try {
      req = JSON.parse(line);
    } catch {
      return;
    }
    if (req.id === undefined) return;
    try {
      if (req.method === "initialize") {
        write({ jsonrpc: "2.0", id: req.id, result: { protocolVersion: "2025-03-26", capabilities: { tools: {} } } });
      } else if (req.method === "tools/list") {
        write({ jsonrpc: "2.0", id: req.id, result: { tools: TOOL_SPECS } });
      } else if (req.method === "tools/call") {
        const res = await srv.handleToolCall(req.params?.name, req.params?.arguments);
        write({ jsonrpc: "2.0", id: req.id, result: res });
      } else {
        write({ jsonrpc: "2.0", id: req.id, error: { code: -32601, message: `method not found: ${req.method}` } });
      }
    } catch (err) {
      write({ jsonrpc: "2.0", id: req.id, result: errText(srv.redact(err?.message || String(err))) });
    }
  }

  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    rpcQueue = rpcQueue.then(() => processLine(line)).catch(() => {});
  });
  rl.on("close", () => {
    rpcQueue = rpcQueue.finally(() => srv.closeBrowser());
  });
  for (const sig of ["SIGTERM", "SIGINT"]) {
    process.on(sig, () => {
      srv.closeBrowser().finally(() => process.exit(0));
    });
  }
}

function isDirectEntry() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(fsSync.realpathSync(process.argv[1])).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

if (isDirectEntry()) {
  runStdio();
}
