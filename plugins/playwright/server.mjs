#!/usr/bin/env node
// Optional MCP stdio server for @graft-client/plugin-playwright.
// Loaded on demand by graft-agent PluginHost; keeps Go graft-agent zero-CGO and dependency-free.

import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import readline from "node:readline";
import { pathToFileURL } from "node:url";
import {
  DEFAULT_MAX_IMAGE_BYTES,
  checkImageBudget,
  redactSensitiveText,
  resolveAndValidateTargetURL,
  validateCredentialRef,
  validateTargetURL,
} from "./policy.mjs";

export const TOOL_SPECS = [
  {
    name: "navigate",
    description: "Navigate isolated browser context to an allowlisted origin (gemini.google.com and cloud metadata are permanently blocked).",
    riskTier: "A",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: { url: { type: "string" }, wait_until: { type: "string", enum: ["load", "domcontentloaded", "networkidle"] } },
      required: ["url"],
    },
  },
  {
    name: "snapshot",
    description: "Return compact ARIA accessibility tree snapshot of the current isolated page (preferred over screenshots).",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "interact",
    description: "Perform click, fill, select, or press on the isolated page. Supports credential_ref referencing a local env var name without exposing passwords in prompts.",
    riskTier: "B",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["click", "fill", "select", "press"] },
        selector: { type: "string" },
        value: { type: "string" },
        credential_ref: { type: "string" },
      },
      required: ["action", "selector"],
    },
  },
  {
    name: "screenshot",
    description: "Capture JPEG/PNG screenshot of the isolated page or selector, enforced under max_image_bytes (default 1.5 MiB, hard max 2 MiB).",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        selector: { type: "string" },
        full_page: { type: "boolean" },
        type: { type: "string", enum: ["jpeg", "png"] },
      },
    },
  },
  {
    name: "console",
    description: "Read redacted console errors captured on the isolated page.",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "auth_open",
    description: "Open a visible isolated browser window for manual user login so credentials never pass through LLM context (Tier C).",
    riskTier: "C",
    annotations: { readOnlyHint: false, destructiveHint: true },
    inputSchema: { type: "object", properties: { url: { type: "string" } }, required: ["url"] },
  },
  {
    name: "close",
    description: "Close the isolated browser context and discard ephemeral profile state.",
    riskTier: "A",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: { type: "object", properties: {} },
  },
];

const DEFAULT_ACTION_TIMEOUT_MS = 30000;
const MAX_CONSOLE_ERRORS = 200;
const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_PINNED_RESPONSE_BYTES = 16 * 1024 * 1024;
const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

export function createPinnedLookup(pinnedIP) {
  const ip = String(pinnedIP || "").trim();
  const family = net.isIP(ip);
  if (family === 0) {
    throw new Error(`invalid pinned IP: ${ip}`);
  }
  return (_hostname, options, callback) => {
    const cb = typeof options === "function" ? options : callback;
    const opts = typeof options === "object" && options !== null ? options : {};
    if (opts.all) {
      cb(null, [{ address: ip, family }]);
      return;
    }
    cb(null, ip, family);
  };
}

function sanitizeHeadersForForward(rawHeaders = {}, { stripLength = false } = {}) {
  const out = {};
  for (const [key, val] of Object.entries(rawHeaders || {})) {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || lower === "host") continue;
    if (stripLength && lower === "content-length") continue;
    if (val !== undefined) out[lower] = val;
  }
  return out;
}

export function pinnedHttpFetch({
  url,
  method = "GET",
  headers = {},
  body = null,
  pinnedIP,
  timeoutMs = DEFAULT_ACTION_TIMEOUT_MS,
  maxResponseBytes = MAX_PINNED_RESPONSE_BYTES,
}) {
  const parsed = new URL(url);
  const isTLS = parsed.protocol === "https:";
  const transport = isTLS ? https : http;
  const lookup = createPinnedLookup(pinnedIP);
  const bodyBuf = body && body.length > 0 ? Buffer.from(body) : null;
  const reqHeaders = sanitizeHeadersForForward(headers, { stripLength: true });
  reqHeaders.host = parsed.host;
  if (bodyBuf) {
    reqHeaders["content-length"] = String(bodyBuf.length);
  }
  const reqOpts = {
    protocol: parsed.protocol,
    hostname: parsed.hostname,
    port: parsed.port || (isTLS ? 443 : 80),
    path: `${parsed.pathname}${parsed.search}`,
    method,
    headers: reqHeaders,
    lookup,
    timeout: timeoutMs,
    ...(isTLS ? { servername: parsed.hostname } : {}),
  };

  return new Promise((resolve, reject) => {
    const req = transport.request(reqOpts, (res) => {
      const chunks = [];
      let total = 0;
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total > maxResponseBytes) {
          req.destroy(new Error(`response exceeds max size ${maxResponseBytes} bytes`));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => {
        const resHeaders = sanitizeHeadersForForward(res.headers, { stripLength: true });
        resolve({
          status: res.statusCode || 200,
          headers: resHeaders,
          body: Buffer.concat(chunks),
        });
      });
      res.on("error", reject);
    });
    req.on("timeout", () => {
      req.destroy(new Error(`pinned request timed out after ${timeoutMs}ms`));
    });
    req.on("error", reject);
    if (bodyBuf) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function parseConfigEnv(rawEnv = process.env.GRAFT_PLUGIN_CONFIG) {
  try {
    const raw = rawEnv || "{}";
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function okText(text) {
  return { content: [{ type: "text", text }] };
}

function errText(text) {
  return { isError: true, content: [{ type: "text", text }] };
}

export function truncateUTF8(text, maxBytes) {
  const str = String(text || "");
  const buf = Buffer.from(str, "utf8");
  if (buf.length <= maxBytes) return str;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) end -= 1;
  return `${buf.subarray(0, end).toString("utf8")}\n... [snapshot truncated at ${maxBytes} bytes]`;
}

export function createPlaywrightServer({
  policy = parseConfigEnv(),
  loadPlaywright = () => import("playwright"),
  env = process.env,
  lookupAll = (h) => dns.lookup(h, { all: true }),
  pinnedFetch = pinnedHttpFetch,
} = {}) {
  const injectedSecrets = new Set();
  const consoleErrors = [];
  let playwrightMod = null;
  let browser = null;
  let context = null;
  let page = null;

  function redact(txt) {
    return redactSensitiveText(txt, [...injectedSecrets]);
  }

  function pushConsoleError(msg) {
    consoleErrors.push(redact(msg));
    if (consoleErrors.length > MAX_CONSOLE_ERRORS) {
      consoleErrors.splice(0, consoleErrors.length - MAX_CONSOLE_ERRORS);
    }
  }

  function resetBrowserState() {
    context = null;
    browser = null;
    page = null;
    consoleErrors.length = 0;
    injectedSecrets.clear();
  }

  function isBrowserConnected() {
    return Boolean(browser && (typeof browser.isConnected !== "function" || browser.isConnected()));
  }

  function ensureActivePageAllowed() {
    if (!page || !isBrowserConnected()) {
      resetBrowserState();
      return errText("no active page; call navigate first");
    }
    const check = validateTargetURL(page.url(), policy);
    if (!check.ok) {
      return errText(`active page blocked: ${check.reason}`);
    }
    return null;
  }

  async function closeBrowser() {
    const oldContext = context;
    const oldBrowser = browser;
    resetBrowserState();
    try {
      if (oldContext) await oldContext.close();
    } catch { /* ignore shutdown errors */ }
    try {
      if (oldBrowser) await oldBrowser.close();
    } catch { /* ignore shutdown errors */ }
  }

  async function ensureBrowser(headless = true) {
    if (!playwrightMod) {
      try {
        playwrightMod = await loadPlaywright();
      } catch {
        throw new Error("playwright package is not installed. Run `npm install playwright && npx playwright install chromium` inside plugins/playwright/.");
      }
    }
    if (browser && !isBrowserConnected()) {
      resetBrowserState();
    }
    if (!browser) {
      const launched = await playwrightMod.chromium.launch({ headless });
      browser = launched;
      if (typeof launched.on === "function") {
        launched.on("disconnected", () => {
          if (browser === launched) {
            resetBrowserState();
          }
        });
      }
    }
    if (!context) {
      const vp = policy.viewport || { width: 1280, height: 800 };
      context = await browser.newContext({
        viewport: { width: vp.width || 1280, height: vp.height || 800 },
        acceptDownloads: false,
        serviceWorkers: "block",
      });
      if (typeof context.setDefaultTimeout === "function") {
        context.setDefaultTimeout(DEFAULT_ACTION_TIMEOUT_MS);
      }
      await context.route("**/*", async (route) => {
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
      page = await context.newPage();
      page.on("pageerror", (err) => pushConsoleError(err.message));
      page.on("console", (msg) => {
        if (msg.type() === "error") pushConsoleError(msg.text());
      });
    }
    return page;
  }

  async function handleToolCall(name, rawArgs = {}) {
    const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
    switch (name) {
      case "navigate": {
        const check = await resolveAndValidateTargetURL(args.url, policy, lookupAll);
        if (!check.ok) return errText(`navigation blocked: ${check.reason}`);
        const p = await ensureBrowser(true);
        await p.goto(check.url, { waitUntil: args.wait_until || "domcontentloaded" });
        const finalCheck = validateTargetURL(p.url(), policy);
        if (!finalCheck.ok) {
          try {
            await p.goto("about:blank");
          } catch { /* ignore reset errors */ }
          return errText(`navigation blocked after redirect: ${finalCheck.reason}`);
        }
        return okText(JSON.stringify({ url: redact(p.url()), title: redact(await p.title()) }));
      }
      case "snapshot": {
        const guard = ensureActivePageAllowed();
        if (guard) return guard;
        const snap = await page.locator("body").ariaSnapshot();
        return okText(truncateUTF8(redact(snap), MAX_SNAPSHOT_BYTES));
      }
      case "interact": {
        const guard = ensureActivePageAllowed();
        if (guard) return guard;
        if (typeof args.selector !== "string" || !args.selector.trim()) {
          return errText("selector must be a non-empty string");
        }
        const loc = page.locator(args.selector);
        if (args.action === "click") await loc.click();
        else if (args.action === "fill") {
          let val = String(args.value || "");
          if (args.credential_ref) {
            const refCheck = validateCredentialRef(args.credential_ref, policy);
            if (!refCheck.ok) return errText(`invalid credential_ref: ${refCheck.reason}`);
            val = env[refCheck.ref] || "";
            if (!val) return errText("configured credential_ref is unavailable");
            injectedSecrets.add(val);
          }
          await loc.fill(val);
        } else if (args.action === "select") await loc.selectOption(String(args.value || ""));
        else if (args.action === "press") await loc.press(String(args.value || "Enter"));
        else return errText(`unsupported action: ${args.action}`);
        return okText(`ok:${args.action}`);
      }
      case "screenshot": {
        const guard = ensureActivePageAllowed();
        if (guard) return guard;
        const imgType = args.type === "png" ? "png" : "jpeg";
        const opts = { type: imgType, fullPage: Boolean(args.full_page) };
        if (imgType === "jpeg") opts.quality = 80;
        let buf;
        if (args.selector !== undefined && args.selector !== null && args.selector !== "") {
          if (typeof args.selector !== "string" || !args.selector.trim()) {
            return errText("selector must be a non-empty string");
          }
          buf = await page.locator(args.selector).screenshot(opts);
        } else {
          buf = await page.screenshot(opts);
        }
        const budget = checkImageBudget(buf.length, policy.max_image_bytes || DEFAULT_MAX_IMAGE_BYTES);
        if (!budget.ok) return errText(`${budget.reason}; crop via selector or switch to type="jpeg"`);
        return {
          content: [
            { type: "text", text: JSON.stringify({ mime: `image/${imgType}`, bytes: buf.length }) },
            { type: "image", mimeType: `image/${imgType}`, data: buf.toString("base64") },
          ],
        };
      }
      case "console": {
        const items = consoleErrors.splice(0, 100);
        return okText(JSON.stringify({ errors: items }));
      }
      case "auth_open": {
        const check = validateTargetURL(args.url, policy);
        if (!check.ok) return errText(`auth_open blocked: ${check.reason}`);
        return errText("auth_open requires local interactive desktop confirmation before launching a visible login window.");
      }
      case "close": {
        await closeBrowser();
        return okText("closed");
      }
      default:
        return errText(`unknown tool: ${name}`);
    }
  }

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

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runStdio();
}
