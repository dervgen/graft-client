#!/usr/bin/env node
// Optional MCP stdio server for @graft-client/plugin-playwright.
// Loaded on demand by graft-agent PluginHost; keeps Go graft-agent zero-CGO and dependency-free.

import dns from "node:dns/promises";
import fs from "node:fs/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  DEFAULT_MAX_IMAGE_BYTES,
  DEFAULT_TRACE_MAX_FILES,
  MAX_DEVICE_SCALE_FACTOR,
  MAX_PERF_SAMPLE_MS,
  MAX_POINTER_DELAY_MS,
  MAX_POINTER_STEPS,
  MAX_POINTER_TOTAL_DELAY_MS,
  MAX_TRACE_BYTES,
  MAX_TRACE_FILES,
  MIN_DEVICE_SCALE_FACTOR,
  MIN_PERF_SAMPLE_MS,
  checkImageBudget,
  redactSensitiveText,
  resolveAndValidateTargetURL,
  sanitizeNetworkURL,
  validateCDPEndpoint,
  validateCDPPageURL,
  validateCredentialRef,
  validateTargetURL,
} from "./policy.mjs";

const VIEWPORT_SCHEMA_PROPS = {
  viewport: {
    type: "object",
    properties: {
      width: { type: "integer", minimum: 320, maximum: 3840 },
      height: { type: "integer", minimum: 320, maximum: 2160 },
    },
    required: ["width", "height"],
  },
  device: {
    type: "string",
    enum: ["desktop", "tablet", "mobile"],
    description: "Optional viewport preset: desktop (1440x900), tablet (768x1024), or mobile (390x844).",
  },
};

const MODIFIER_ENUM = ["Alt", "Control", "Meta", "Shift"];
const BUTTON_ENUM = ["left", "middle", "right"];

const POINT_TARGET_SCHEMA = {
  type: "object",
  properties: {
    x: { type: "number" },
    y: { type: "number" },
    selector: { type: "string" },
    rx: { type: "number", minimum: 0, maximum: 1 },
    ry: { type: "number", minimum: 0, maximum: 1 },
  },
  description: "Either absolute page coordinates {x, y} or element-relative normalized coordinates {selector, rx, ry} in [0, 1].",
};

export const TOOL_SPECS = [
  {
    name: "navigate",
    description: "Navigate isolated browser context to an allowlisted origin with optional viewport/device sizing (gemini.google.com and cloud metadata are permanently blocked).",
    riskTier: "A",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string" },
        wait_until: { type: "string", enum: ["load", "domcontentloaded", "networkidle"] },
        ...VIEWPORT_SCHEMA_PROPS,
      },
      required: ["url"],
    },
  },
  {
    name: "resize",
    description: "Resize the active isolated page viewport in place without reloading DOM state (supports desktop/tablet/mobile presets or explicit 320..3840 x 320..2160 dimensions).",
    riskTier: "A",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: { ...VIEWPORT_SCHEMA_PROPS },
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
    description: "Perform click, double_click, right_click, hover, fill, clear, select, or press on an element selector. Supports button, modifiers, and credential_ref.",
    riskTier: "B",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["click", "double_click", "right_click", "hover", "fill", "clear", "select", "press"] },
        selector: { type: "string" },
        value: { type: "string" },
        button: { type: "string", enum: BUTTON_ENUM },
        modifiers: { type: "array", items: { type: "string", enum: MODIFIER_ENUM } },
        credential_ref: { type: "string" },
      },
      required: ["action", "selector"],
    },
  },
  {
    name: "pointer",
    description: "Dispatch coordinate or canvas-relative pointer gestures (move, down, up, click, double_click, drag, wheel) with mouse buttons, modifiers, and smooth step interpolation.",
    riskTier: "B",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["move", "down", "up", "click", "double_click", "drag", "wheel"] },
        point: POINT_TARGET_SCHEMA,
        from: POINT_TARGET_SCHEMA,
        to: POINT_TARGET_SCHEMA,
        button: { type: "string", enum: BUTTON_ENUM },
        modifiers: { type: "array", items: { type: "string", enum: MODIFIER_ENUM } },
        steps: { type: "integer", minimum: 1, maximum: MAX_POINTER_STEPS },
        delay_ms: { type: "integer", minimum: 0, maximum: MAX_POINTER_DELAY_MS },
        delta_x: { type: "number" },
        delta_y: { type: "number" },
      },
      required: ["action"],
    },
  },
  {
    name: "keyboard",
    description: "Dispatch page-level keyboard events (press, down, up, type, or ime_compose to verify IME composition guards) without requiring a target selector.",
    riskTier: "B",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["press", "down", "up", "type", "ime_compose"] },
        key: { type: "string" },
        text: { type: "string" },
        modifiers: { type: "array", items: { type: "string", enum: MODIFIER_ENUM } },
      },
      required: ["action"],
    },
  },
  {
    name: "inspect_element",
    description: "Read-only DOM/layout/hit-test probe returning elementsFromPoint stack, pointer-events/z-index/overflow styles, activeElement focus, and canvas backing vs CSS DPR metrics.",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        selector: { type: "string" },
        x: { type: "number" },
        y: { type: "number" },
      },
    },
  },
  {
    name: "screenshot",
    description: "Capture JPEG/PNG screenshot of the isolated page, selector, or clip region (optionally switching viewport/device in place first), enforced under max_image_bytes (default 1.5 MiB, hard max 2 MiB).",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        selector: { type: "string" },
        full_page: { type: "boolean" },
        type: { type: "string", enum: ["jpeg", "png"] },
        clip: {
          type: "object",
          properties: {
            x: { type: "number", minimum: 0 },
            y: { type: "number", minimum: 0 },
            width: { type: "number", minimum: 1 },
            height: { type: "number", minimum: 1 },
          },
          required: ["x", "y", "width", "height"],
        },
        ...VIEWPORT_SCHEMA_PROPS,
      },
    },
  },
  {
    name: "console",
    description: "Read redacted console messages captured on the page (defaults to errors; pass include_warnings=true or levels=['error','warning','log'] for full diagnostics).",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        levels: { type: "array", items: { type: "string", enum: ["error", "warning", "log", "info", "debug"] } },
        include_warnings: { type: "boolean" },
        clear: { type: "boolean" },
      },
    },
  },
  {
    name: "network",
    description: "Read redacted network failure, slow-request, and WebSocket lifecycle events from the page ring buffer (never exposes auth headers, cookies, or bodies).",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        failed_only: { type: "boolean" },
        min_duration_ms: { type: "number", minimum: 0 },
        include_ws: { type: "boolean" },
        limit: { type: "integer", minimum: 1, maximum: 200 },
        clear: { type: "boolean" },
      },
    },
  },
  {
    name: "perf_metrics",
    description: "Measure read-only rAF FPS/frame-time percentiles, DOM count, JS heap, and optional canvas blank/luma statistics to diagnose freezes or blank rendering without large screenshots.",
    riskTier: "A",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        sample_ms: { type: "integer", minimum: MIN_PERF_SAMPLE_MS, maximum: MAX_PERF_SAMPLE_MS },
        canvas_selector: { type: "string" },
      },
    },
  },
  {
    name: "trace_session",
    description: "Start, stop, or inspect a bounded Playwright trace recording (screenshots + DOM snapshots, no sources) saved under the local plugin artifact directory.",
    riskTier: "B",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: "object",
      properties: {
        action: { type: "string", enum: ["start", "stop", "status"] },
        name: { type: "string" },
      },
      required: ["action"],
    },
  },
  {
    name: "close",
    description: "Close the isolated browser context (or disconnect cleanly without closing the host app in CDP attach mode).",
    riskTier: "A",
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: { type: "object", properties: {} },
  },
];

const DEFAULT_ACTION_TIMEOUT_MS = 30000;
const MAX_CONSOLE_ENTRIES = 200;
const MAX_NETWORK_ENTRIES = 200;
const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_PINNED_RESPONSE_BYTES = 16 * 1024 * 1024;
const MAX_KEYBOARD_TEXT_LEN = 4096;
const MAX_WHEEL_DELTA = 10000;
const VALID_MODIFIER_SET = new Set(MODIFIER_ENUM);
const VALID_BUTTON_SET = new Set(BUTTON_ENUM);
const SAFE_TRACE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/;

export const VIEWPORT_MIN_WIDTH = 320;
export const VIEWPORT_MAX_WIDTH = 3840;
export const VIEWPORT_MIN_HEIGHT = 320;
export const VIEWPORT_MAX_HEIGHT = 2160;
export const DEVICE_VIEWPORTS = Object.freeze({
  desktop: Object.freeze({ width: 1440, height: 900 }),
  tablet: Object.freeze({ width: 768, height: 1024 }),
  mobile: Object.freeze({ width: 390, height: 844 }),
});

export function resolveViewportSpec(args = {}) {
  const hasDevice = args.device !== undefined && args.device !== null && args.device !== "";
  const hasViewport = args.viewport !== undefined && args.viewport !== null;
  if (!hasDevice && !hasViewport) {
    return { ok: true, viewport: null };
  }
  let resolved = null;
  if (hasDevice) {
    const key = String(args.device).trim().toLowerCase();
    const preset = Object.hasOwn(DEVICE_VIEWPORTS, key) ? DEVICE_VIEWPORTS[key] : null;
    if (!preset) {
      return { ok: false, reason: "unsupported device preset (expected desktop, tablet, or mobile)" };
    }
    resolved = { width: preset.width, height: preset.height };
  }
  if (hasViewport) {
    if (typeof args.viewport !== "object" || Array.isArray(args.viewport)) {
      return { ok: false, reason: "viewport must be an object with integer width and height" };
    }
    const { width, height } = args.viewport;
    if (
      !Number.isInteger(width) ||
      !Number.isInteger(height) ||
      width < VIEWPORT_MIN_WIDTH ||
      width > VIEWPORT_MAX_WIDTH ||
      height < VIEWPORT_MIN_HEIGHT ||
      height > VIEWPORT_MAX_HEIGHT
    ) {
      return {
        ok: false,
        reason: `viewport width must be ${VIEWPORT_MIN_WIDTH}..${VIEWPORT_MAX_WIDTH} and height must be ${VIEWPORT_MIN_HEIGHT}..${VIEWPORT_MAX_HEIGHT}`,
      };
    }
    resolved = { width, height };
  }
  return { ok: true, viewport: resolved };
}

export function buildLaunchArgs(policy = {}) {
  const args = [];
  if (policy.enable_webgpu === true) {
    args.push("--enable-unsafe-webgpu", "--ignore-gpu-blocklist");
  }
  if (policy.software_gpu === true) {
    args.push("--use-gl=angle", "--use-angle=swiftshader", "--enable-webgl");
  }
  return args;
}

export function validateModifiers(raw) {
  if (raw === undefined || raw === null) return { ok: true, modifiers: [] };
  if (!Array.isArray(raw)) return { ok: false, reason: "modifiers must be an array" };
  const out = [];
  for (const item of raw) {
    const m = String(item || "").trim();
    if (!VALID_MODIFIER_SET.has(m)) {
      return { ok: false, reason: `unsupported modifier ${m} (expected Alt, Control, Meta, or Shift)` };
    }
    if (!out.includes(m)) out.push(m);
  }
  return { ok: true, modifiers: out };
}

export function validatePointerArgs(args = {}) {
  const action = String(args.action || "").trim();
  const allowedActions = new Set(["move", "down", "up", "click", "double_click", "drag", "wheel"]);
  if (!allowedActions.has(action)) {
    return { ok: false, reason: `unsupported pointer action: ${action}` };
  }
  const button = args.button === undefined ? "left" : String(args.button || "").trim();
  if (!VALID_BUTTON_SET.has(button)) {
    return { ok: false, reason: `unsupported mouse button: ${button}` };
  }
  const modCheck = validateModifiers(args.modifiers);
  if (!modCheck.ok) return modCheck;

  let steps = action === "drag" ? 10 : 1;
  if (args.steps !== undefined && args.steps !== null) {
    if (!Number.isInteger(args.steps) || args.steps < 1 || args.steps > MAX_POINTER_STEPS) {
      return { ok: false, reason: `steps must be an integer between 1 and ${MAX_POINTER_STEPS}` };
    }
    steps = args.steps;
  }
  let delayMs = 0;
  if (args.delay_ms !== undefined && args.delay_ms !== null) {
    if (!Number.isInteger(args.delay_ms) || args.delay_ms < 0 || args.delay_ms > MAX_POINTER_DELAY_MS) {
      return { ok: false, reason: `delay_ms must be an integer between 0 and ${MAX_POINTER_DELAY_MS}` };
    }
    delayMs = args.delay_ms;
  }
  if (steps * delayMs > MAX_POINTER_TOTAL_DELAY_MS) {
    return { ok: false, reason: `total pointer gesture duration (${steps * delayMs}ms) exceeds ${MAX_POINTER_TOTAL_DELAY_MS}ms cap` };
  }
  let deltaX = 0;
  let deltaY = 0;
  if (action === "wheel") {
    deltaX = args.delta_x === undefined ? 0 : Number(args.delta_x);
    deltaY = args.delta_y === undefined ? 0 : Number(args.delta_y);
    if (!Number.isFinite(deltaX) || !Number.isFinite(deltaY)) {
      return { ok: false, reason: "wheel delta_x and delta_y must be finite numbers" };
    }
    if (Math.abs(deltaX) > MAX_WHEEL_DELTA || Math.abs(deltaY) > MAX_WHEEL_DELTA) {
      return { ok: false, reason: `wheel delta must be within +/-${MAX_WHEEL_DELTA}` };
    }
  }
  return { ok: true, action, button, modifiers: modCheck.modifiers, steps, delayMs, deltaX, deltaY };
}

export function validatePerfArgs(args = {}) {
  let sampleMs = 500;
  if (args.sample_ms !== undefined && args.sample_ms !== null) {
    if (!Number.isInteger(args.sample_ms) || args.sample_ms < MIN_PERF_SAMPLE_MS || args.sample_ms > MAX_PERF_SAMPLE_MS) {
      return { ok: false, reason: `sample_ms must be an integer between ${MIN_PERF_SAMPLE_MS} and ${MAX_PERF_SAMPLE_MS}` };
    }
    sampleMs = args.sample_ms;
  }
  let canvasSelector = null;
  if (args.canvas_selector !== undefined && args.canvas_selector !== null && args.canvas_selector !== "") {
    if (typeof args.canvas_selector !== "string" || !args.canvas_selector.trim()) {
      return { ok: false, reason: "canvas_selector must be a non-empty string" };
    }
    canvasSelector = args.canvas_selector.trim();
  }
  return { ok: true, sampleMs, canvasSelector };
}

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

function classifyConsoleCategory(level, text) {
  const lower = String(text || "").toLowerCase();
  if (lower.includes("webgpu") || lower.includes("gpudevice") || lower.includes("wgsl") || lower.includes("gpuvalidationerror")) {
    return "webgpu";
  }
  if (lower.includes("webgl") || lower.includes("gl_invalid")) {
    return "webgl";
  }
  if (level === "pageerror") return "pageerror";
  return "console";
}

function defaultTraceDir(policy, env) {
  if (typeof policy.trace_dir === "string" && policy.trace_dir.trim()) {
    return path.resolve(policy.trace_dir.trim());
  }
  if (typeof env.GRAFT_PLUGIN_DATA_DIR === "string" && env.GRAFT_PLUGIN_DATA_DIR.trim()) {
    return path.join(path.resolve(env.GRAFT_PLUGIN_DATA_DIR.trim()), "artifacts", "playwright-traces");
  }
  const pluginDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(pluginDir, "..", "..", "artifacts", "playwright-traces");
}

function resolveTraceMaxFiles(policy) {
  const raw = Number(policy.trace_max_files);
  if (Number.isInteger(raw) && raw >= 1 && raw <= MAX_TRACE_FILES) {
    return raw;
  }
  return DEFAULT_TRACE_MAX_FILES;
}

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
  let context = null;
  let page = null;
  let isCDPAttached = false;
  let traceActive = false;
  let traceStartedAt = 0;
  let traceName = "";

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
    context = null;
    browser = null;
    page = null;
    isCDPAttached = false;
    traceActive = false;
    traceStartedAt = 0;
    traceName = "";
    consoleEntries.length = 0;
    networkEntries.length = 0;
    injectedSecrets.clear();
  }

  function isBrowserConnected() {
    return Boolean(browser && (typeof browser.isConnected !== "function" || browser.isConnected()));
  }

  function validateActivePageURL(rawUrl) {
    return isCDPAttached ? validateCDPPageURL(rawUrl, policy) : validateTargetURL(rawUrl, policy);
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
    if ((!page || !isBrowserConnected()) && policy.cdp_endpoint) {
      try {
        await ensureBrowser();
      } catch (err) {
        return errText(redact(err?.message || String(err)));
      }
    }
    if (!page || !isBrowserConnected()) {
      resetBrowserState();
      return errText("no active page; call navigate first");
    }
    const check = validateActivePageURL(page.url());
    if (!check.ok) {
      return errText(`active page blocked: ${check.reason}`);
    }
    return null;
  }

  async function closeBrowser() {
    const oldContext = context;
    const oldBrowser = browser;
    const wasCDP = isCDPAttached;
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
        isCDPAttached = true;
        if (typeof connected.on === "function") {
          connected.on("disconnected", () => {
            if (browser === connected) {
              resetBrowserState();
            }
          });
        }
      }
      const contexts = typeof browser.contexts === "function" ? browser.contexts() : [];
      if (!context) {
        context = contexts[0] || (typeof browser.newContext === "function" ? await browser.newContext() : null);
      }
      if (!context) {
        throw new Error("no browser context available on CDP target");
      }
      if (!page) {
        const pages = typeof context.pages === "function" ? context.pages() : [];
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
        if (!picked && typeof context.newPage === "function") {
          picked = await context.newPage();
        }
        if (!picked) {
          throw new Error("no allowlisted page available on CDP target (all open tabs are blocked by plugin policy)");
        }
        page = picked;
        instrumentPage(page);
      }
      return page;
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
      isCDPAttached = false;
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
      const ctxOpts = {
        viewport: { width: vp.width || 1280, height: vp.height || 800 },
        acceptDownloads: false,
        serviceWorkers: "block",
      };
      const dsf = Number(policy.device_scale_factor);
      if (Number.isFinite(dsf) && dsf >= MIN_DEVICE_SCALE_FACTOR && dsf <= MAX_DEVICE_SCALE_FACTOR) {
        ctxOpts.deviceScaleFactor = dsf;
      }
      context = await browser.newContext(ctxOpts);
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
      instrumentPage(page);
    }
    return page;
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
      const loc = page.locator(target.selector.trim());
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
        if (typeof page.keyboard?.down === "function") {
          await page.keyboard.down(mod);
          held.push(mod);
        }
      }
      return await fn();
    } finally {
      for (let i = held.length - 1; i >= 0; i -= 1) {
        try {
          await page.keyboard.up(held[i]);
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

  async function handleToolCall(name, rawArgs = {}) {
    const args = rawArgs && typeof rawArgs === "object" ? rawArgs : {};
    switch (name) {
      case "navigate": {
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        const check = await resolveAndValidateTargetURL(args.url, policy, lookupAll);
        if (!check.ok) return errText(`navigation blocked: ${check.reason}`);
        const p = await ensureBrowser(policy.cdp_endpoint ? undefined : policy.headless !== false);
        if (vpCheck.viewport) {
          if (typeof p.setViewportSize !== "function") {
            return errText("viewport resizing is unavailable on active browser page");
          }
          await p.setViewportSize(vpCheck.viewport);
        }
        await p.goto(check.url, { waitUntil: args.wait_until || "domcontentloaded" });
        const finalCheck = validateActivePageURL(p.url());
        if (!finalCheck.ok) {
          try {
            await p.goto("about:blank");
          } catch { /* ignore reset errors */ }
          return errText(`navigation blocked after redirect: ${finalCheck.reason}`);
        }
        const navOut = { url: redact(p.url()), title: redact(await p.title()) };
        if (vpCheck.viewport) navOut.viewport = vpCheck.viewport;
        return okText(JSON.stringify(navOut));
      }
      case "resize": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        if (!vpCheck.viewport) return errText("invalid viewport: specify viewport {width, height} or device (desktop, tablet, mobile)");
        if (typeof page.setViewportSize !== "function") {
          return errText("viewport resizing is unavailable on active browser page");
        }
        await page.setViewportSize(vpCheck.viewport);
        return okText(JSON.stringify({ viewport: vpCheck.viewport }));
      }
      case "snapshot": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const snap = await page.locator("body").ariaSnapshot();
        return okText(truncateUTF8(redact(snap), MAX_SNAPSHOT_BYTES));
      }
      case "interact": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        if (typeof args.selector !== "string" || !args.selector.trim()) {
          return errText("selector must be a non-empty string");
        }
        const modCheck = validateModifiers(args.modifiers);
        if (!modCheck.ok) return errText(modCheck.reason);
        if (args.button !== undefined && !VALID_BUTTON_SET.has(String(args.button))) {
          return errText(`unsupported button: ${args.button}`);
        }
        const loc = page.locator(args.selector);
        const clickOpts = {};
        if (args.button) clickOpts.button = String(args.button);
        if (modCheck.modifiers.length > 0) clickOpts.modifiers = modCheck.modifiers;
        const hasClickOpts = Object.keys(clickOpts).length > 0;

        if (args.action === "click") {
          if (hasClickOpts) await loc.click(clickOpts);
          else await loc.click();
        } else if (args.action === "double_click") {
          if (hasClickOpts) await loc.dblclick(clickOpts);
          else await loc.dblclick();
        } else if (args.action === "right_click") {
          await loc.click({ ...clickOpts, button: "right" });
        } else if (args.action === "hover") {
          if (modCheck.modifiers.length > 0) await loc.hover({ modifiers: modCheck.modifiers });
          else await loc.hover();
        } else if (args.action === "clear") {
          if (typeof loc.clear === "function") await loc.clear();
          else await loc.fill("");
        } else if (args.action === "fill") {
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
        else if (args.action === "press") {
          const key = String(args.value || "Enter");
          if (modCheck.modifiers.length > 0) {
            await loc.press(`${modCheck.modifiers.join("+")}+${key}`);
          } else {
            await loc.press(key);
          }
        } else return errText(`unsupported action: ${args.action}`);
        return okText(`ok:${args.action}`);
      }
      case "pointer": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const check = validatePointerArgs(args);
        if (!check.ok) return errText(check.reason);
        if (!page.mouse) return errText("page.mouse is unavailable on active browser page");

        const { action, button, modifiers, steps, delayMs, deltaX, deltaY } = check;
        if (action === "drag") {
          const fromPt = await resolvePointTarget(args.from);
          if (!fromPt.ok) return errText(`invalid from: ${fromPt.reason}`);
          const toPt = await resolvePointTarget(args.to);
          if (!toPt.ok) return errText(`invalid to: ${toPt.reason}`);
          await withHeldModifiers(modifiers, async () => {
            await page.mouse.move(fromPt.x, fromPt.y);
            await page.mouse.down({ button });
            for (let i = 1; i <= steps; i += 1) {
              const t = i / steps;
              const nx = fromPt.x + (toPt.x - fromPt.x) * t;
              const ny = fromPt.y + (toPt.y - fromPt.y) * t;
              await page.mouse.move(nx, ny);
              await sleepMs(delayMs);
            }
            await page.mouse.up({ button });
          });
          return okText(JSON.stringify({ ok: true, action, from: { x: fromPt.x, y: fromPt.y }, to: { x: toPt.x, y: toPt.y }, button, modifiers, steps }));
        }

        const ptRaw = args.point || args.from;
        let pt = null;
        if (ptRaw !== undefined || action !== "up") {
          pt = await resolvePointTarget(ptRaw);
          if (!pt.ok) return errText(`invalid point: ${pt.reason}`);
        }

        await withHeldModifiers(modifiers, async () => {
          if (action === "move") {
            await page.mouse.move(pt.x, pt.y, { steps });
          } else if (action === "down") {
            await page.mouse.move(pt.x, pt.y);
            await page.mouse.down({ button });
          } else if (action === "up") {
            if (pt) await page.mouse.move(pt.x, pt.y);
            await page.mouse.up({ button });
          } else if (action === "click") {
            await page.mouse.click(pt.x, pt.y, { button });
          } else if (action === "double_click") {
            await page.mouse.dblclick(pt.x, pt.y, { button });
          } else if (action === "wheel") {
            await page.mouse.move(pt.x, pt.y);
            await page.mouse.wheel(deltaX, deltaY);
          }
        });
        return okText(JSON.stringify({ ok: true, action, point: pt ? { x: pt.x, y: pt.y } : null, button, modifiers, ...(action === "wheel" ? { delta_x: deltaX, delta_y: deltaY } : {}) }));
      }
      case "keyboard": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const action = String(args.action || "").trim();
        const modCheck = validateModifiers(args.modifiers);
        if (!modCheck.ok) return errText(modCheck.reason);

        if (action === "ime_compose") {
          const text = String(args.text || "");
          if (!text || text.length > MAX_KEYBOARD_TEXT_LEN) {
            return errText(`ime_compose text must be 1..${MAX_KEYBOARD_TEXT_LEN} chars`);
          }
          if (typeof page.evaluate !== "function") {
            return errText("page.evaluate is unavailable on active browser page");
          }
          const res = await page.evaluate((composeText) => {
            const el = document.activeElement || document.body;
            if (!el) return { dispatched: false };
            el.dispatchEvent(new CompositionEvent("compositionstart", { bubbles: true, cancelable: true, data: "" }));
            el.dispatchEvent(new CompositionEvent("compositionupdate", { bubbles: true, cancelable: true, data: composeText }));
            el.dispatchEvent(new CompositionEvent("compositionend", { bubbles: true, cancelable: true, data: composeText }));
            return { dispatched: true, targetTag: el.tagName.toLowerCase(), targetId: el.id || "" };
          }, text);
          return okText(JSON.stringify({ ok: true, action, ...res }));
        }

        if (!page.keyboard) return errText("page.keyboard is unavailable on active browser page");
        if (action === "type") {
          const text = String(args.text || "");
          if (text.length > MAX_KEYBOARD_TEXT_LEN) {
            return errText(`text exceeds max length ${MAX_KEYBOARD_TEXT_LEN}`);
          }
          await page.keyboard.type(text);
          return okText(JSON.stringify({ ok: true, action, length: text.length }));
        }
        const key = String(args.key || "").trim();
        if (!key) return errText("key must be a non-empty string");
        if (action === "press") {
          const combo = modCheck.modifiers.length > 0 ? `${modCheck.modifiers.join("+")}+${key}` : key;
          await page.keyboard.press(combo);
        } else if (action === "down") {
          await page.keyboard.down(key);
        } else if (action === "up") {
          await page.keyboard.up(key);
        } else {
          return errText(`unsupported keyboard action: ${action}`);
        }
        return okText(JSON.stringify({ ok: true, action, key, modifiers: modCheck.modifiers }));
      }
      case "inspect_element": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        if (typeof page.evaluate !== "function") {
          return errText("page.evaluate is unavailable on active browser page");
        }
        const selector = typeof args.selector === "string" && args.selector.trim() ? args.selector.trim() : null;
        const hasXY = args.x !== undefined && args.y !== undefined;
        let x = null;
        let y = null;
        if (hasXY) {
          x = Number(args.x);
          y = Number(args.y);
          if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0) {
            return errText("x and y must be finite non-negative numbers");
          }
        }
        const data = await page.evaluate(({ sel, px, py }) => {
          const summarizeEl = (el) => {
            if (!el || !(el instanceof Element)) return null;
            const cs = window.getComputedStyle(el);
            const r = el.getBoundingClientRect();
            const out = {
              tag: el.tagName.toLowerCase(),
              id: el.id || "",
              tectonId: el.getAttribute("data-tecton-id") || "",
              testId: el.getAttribute("data-testid") || "",
              role: el.getAttribute("role") || "",
              className: typeof el.className === "string" ? el.className.slice(0, 160) : "",
              pointerEvents: cs.pointerEvents,
              zIndex: cs.zIndex,
              position: cs.position,
              overflow: cs.overflow,
              visibility: cs.visibility,
              opacity: cs.opacity,
              cursor: cs.cursor,
              rect: {
                x: Math.round(r.x * 100) / 100,
                y: Math.round(r.y * 100) / 100,
                width: Math.round(r.width * 100) / 100,
                height: Math.round(r.height * 100) / 100,
              },
            };
            if (el.tagName.toLowerCase() === "canvas") {
              const dpr = window.devicePixelRatio || 1;
              out.canvas = {
                backingWidth: el.width,
                backingHeight: el.height,
                cssWidth: Math.round(r.width * 100) / 100,
                cssHeight: Math.round(r.height * 100) / 100,
                expectedBackingWidth: Math.round(r.width * dpr),
                expectedBackingHeight: Math.round(r.height * dpr),
                dprMismatch: Math.abs(el.width - Math.round(r.width * dpr)) > 2 || Math.abs(el.height - Math.round(r.height * dpr)) > 2,
              };
            }
            return out;
          };

          const targetEl = sel ? document.querySelector(sel) : null;
          let probeX = px;
          let probeY = py;
          if ((probeX === null || probeY === null) && targetEl) {
            const tr = targetEl.getBoundingClientRect();
            probeX = tr.x + tr.width / 2;
            probeY = tr.y + tr.height / 2;
          }
          const hitStack = (probeX !== null && probeY !== null && typeof document.elementsFromPoint === "function")
            ? document.elementsFromPoint(probeX, probeY).slice(0, 8).map(summarizeEl)
            : [];
          const canvases = Array.from(document.querySelectorAll("canvas")).slice(0, 8).map(summarizeEl);
          const active = document.activeElement;
          return {
            viewport: {
              innerWidth: window.innerWidth,
              innerHeight: window.innerHeight,
              devicePixelRatio: window.devicePixelRatio || 1,
            },
            activeElement: active ? {
              tag: active.tagName.toLowerCase(),
              id: active.id || "",
              tectonId: active.getAttribute?.("data-tecton-id") || "",
              role: active.getAttribute?.("role") || "",
              isContentEditable: Boolean(active.isContentEditable),
            } : null,
            probePoint: probeX !== null && probeY !== null ? { x: probeX, y: probeY } : null,
            target: summarizeEl(targetEl),
            hitStack,
            canvases,
          };
        }, { sel: selector, px: x, py: y });
        return okText(redact(JSON.stringify(data)));
      }
      case "screenshot": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const vpCheck = resolveViewportSpec(args);
        if (!vpCheck.ok) return errText(`invalid viewport: ${vpCheck.reason}`);
        if (vpCheck.viewport) {
          if (typeof page.setViewportSize !== "function") {
            return errText("viewport resizing is unavailable on active browser page");
          }
          await page.setViewportSize(vpCheck.viewport);
        }
        const imgType = args.type === "png" ? "png" : "jpeg";
        const opts = { type: imgType, fullPage: Boolean(args.full_page) };
        if (imgType === "jpeg") opts.quality = 80;
        if (args.clip !== undefined && args.clip !== null) {
          if (typeof args.clip !== "object" || Array.isArray(args.clip)) {
            return errText("clip must be an object with x, y, width, height");
          }
          const cx = Number(args.clip.x);
          const cy = Number(args.clip.y);
          const cw = Number(args.clip.width);
          const ch = Number(args.clip.height);
          if (!Number.isFinite(cx) || !Number.isFinite(cy) || !Number.isFinite(cw) || !Number.isFinite(ch) || cx < 0 || cy < 0 || cw < 1 || ch < 1) {
            return errText("clip requires finite x>=0, y>=0, width>=1, height>=1");
          }
          opts.clip = { x: cx, y: cy, width: cw, height: ch };
        }
        let buf;
        if (args.selector !== undefined && args.selector !== null && args.selector !== "") {
          if (typeof args.selector !== "string" || !args.selector.trim()) {
            return errText("selector must be a non-empty string");
          }
          delete opts.clip;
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
        const hasExtendedFilter = Array.isArray(args.levels) || args.include_warnings === true || args.clear === false;
        const shouldClear = args.clear !== false;
        if (!hasExtendedFilter) {
          const errors = consoleEntries.filter((e) => e.level === "error").slice(0, 100).map((e) => e.text);
          if (shouldClear) {
            let removed = 0;
            for (let i = 0; i < consoleEntries.length && removed < 100;) {
              if (consoleEntries[i].level === "error") {
                consoleEntries.splice(i, 1);
                removed += 1;
              } else {
                i += 1;
              }
            }
          }
          return okText(JSON.stringify({ errors }));
        }
        const wantedLevels = new Set(
          Array.isArray(args.levels) && args.levels.length > 0
            ? args.levels.map((l) => (l === "warn" ? "warning" : String(l)))
            : ["error", "warning"],
        );
        const matched = consoleEntries.filter((e) => wantedLevels.has(e.level)).slice(0, 100);
        const errors = matched.filter((e) => e.level === "error").map((e) => e.text);
        if (shouldClear) {
          let removed = 0;
          for (let i = 0; i < consoleEntries.length && removed < 100;) {
            if (wantedLevels.has(consoleEntries[i].level)) {
              consoleEntries.splice(i, 1);
              removed += 1;
            } else {
              i += 1;
            }
          }
        }
        return okText(JSON.stringify({ errors, entries: matched }));
      }
      case "network": {
        const failedOnly = args.failed_only !== false;
        const includeWS = args.include_ws !== false;
        const minDuration = Number.isFinite(Number(args.min_duration_ms)) ? Math.max(0, Number(args.min_duration_ms)) : 0;
        const limit = Number.isInteger(args.limit) && args.limit >= 1 && args.limit <= 200 ? args.limit : 50;
        const filtered = networkEntries.filter((e) => {
          if (e.kind === "ws" && !includeWS) return false;
          if (failedOnly && !e.failed && !(minDuration > 0 && e.duration_ms >= minDuration)) return false;
          if (!failedOnly && minDuration > 0 && e.duration_ms < minDuration) return false;
          return true;
        });
        const entries = filtered.slice(-limit);
        if (args.clear === true) {
          networkEntries.length = 0;
        }
        return okText(JSON.stringify({ count: entries.length, total_buffered: networkEntries.length, entries }));
      }
      case "perf_metrics": {
        const guard = await ensureActivePageAllowed();
        if (guard) return guard;
        const check = validatePerfArgs(args);
        if (!check.ok) return errText(check.reason);
        if (typeof page.evaluate !== "function") {
          return errText("page.evaluate is unavailable on active browser page");
        }
        const metrics = await page.evaluate(async ({ sampleMs, canvasSel }) => {
          const deltas = [];
          await new Promise((resolve) => {
            const start = performance.now();
            let last = start;
            const tick = (now) => {
              deltas.push(now - last);
              last = now;
              if (now - start >= sampleMs) {
                resolve();
                return;
              }
              requestAnimationFrame(tick);
            };
            requestAnimationFrame(tick);
          });
          const sorted = deltas.slice(1).sort((a, b) => a - b);
          const pct = (p) => (sorted.length === 0 ? 0 : sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]);
          const avg = sorted.length > 0 ? sorted.reduce((a, b) => a + b, 0) / sorted.length : 0;
          const mem = performance.memory
            ? {
                usedJSHeapMB: Math.round((performance.memory.usedJSHeapSize / (1024 * 1024)) * 100) / 100,
                totalJSHeapMB: Math.round((performance.memory.totalJSHeapSize / (1024 * 1024)) * 100) / 100,
              }
            : null;
          let canvasStats = null;
          if (canvasSel) {
            const el = document.querySelector(canvasSel);
            if (!el || el.tagName.toLowerCase() !== "canvas") {
              canvasStats = { found: false };
            } else {
              const r = el.getBoundingClientRect();
              canvasStats = {
                found: true,
                backingWidth: el.width,
                backingHeight: el.height,
                cssWidth: Math.round(r.width * 100) / 100,
                cssHeight: Math.round(r.height * 100) / 100,
                readbackUnavailable: false,
              };
              try {
                const probe = document.createElement("canvas");
                probe.width = 64;
                probe.height = 64;
                const ctx2d = probe.getContext("2d", { willReadFrequently: true });
                if (ctx2d) {
                  ctx2d.drawImage(el, 0, 0, 64, 64);
                  const img = ctx2d.getImageData(0, 0, 64, 64).data;
                  let nonZero = 0;
                  let sumLuma = 0;
                  let sumSq = 0;
                  const n = 64 * 64;
                  for (let i = 0; i < img.length; i += 4) {
                    const rC = img[i];
                    const gC = img[i + 1];
                    const bC = img[i + 2];
                    const aC = img[i + 3];
                    if (aC > 0 && (rC > 0 || gC > 0 || bC > 0)) nonZero += 1;
                    const luma = 0.2126 * rC + 0.7152 * gC + 0.0722 * bC;
                    sumLuma += luma;
                    sumSq += luma * luma;
                  }
                  const mean = sumLuma / n;
                  const stdDev = Math.sqrt(Math.max(0, sumSq / n - mean * mean));
                  canvasStats.nonZeroRatio = Math.round((nonZero / n) * 10000) / 10000;
                  canvasStats.lumaMean = Math.round(mean * 100) / 100;
                  canvasStats.lumaStdDev = Math.round(stdDev * 100) / 100;
                  canvasStats.likelyBlank = stdDev < 1.0;
                } else {
                  canvasStats.readbackUnavailable = true;
                }
              } catch {
                canvasStats.readbackUnavailable = true;
              }
            }
          }
          return {
            sampleMs,
            frameCount: sorted.length,
            fps: avg > 0 ? Math.round((1000 / avg) * 10) / 10 : 0,
            frameMsP50: Math.round(pct(0.5) * 100) / 100,
            frameMsP95: Math.round(pct(0.95) * 100) / 100,
            frameMsMax: sorted.length > 0 ? Math.round(sorted[sorted.length - 1] * 100) / 100 : 0,
            domNodes: document.getElementsByTagName("*").length,
            memory: mem,
            canvas: canvasStats,
          };
        }, { sampleMs: check.sampleMs, canvasSel: check.canvasSelector });
        return okText(JSON.stringify(metrics));
      }
      case "trace_session": {
        const action = String(args.action || "").trim();
        const dir = defaultTraceDir(policy, env);
        if (action === "status") {
          return okText(JSON.stringify({
            active: traceActive,
            name: traceName || null,
            started_at: traceStartedAt || null,
            trace_dir: dir,
          }));
        }
        if (action === "start") {
          const guard = await ensureActivePageAllowed();
          if (guard) return guard;
          if (traceActive) return errText("a trace session is already active; call trace_session(action='stop') first");
          if (!context?.tracing || typeof context.tracing.start !== "function") {
            return errText("context.tracing is unavailable on active browser context");
          }
          const rawName = args.name ? String(args.name).trim() : `trace-${Date.now()}`;
          if (!SAFE_TRACE_NAME_RE.test(rawName)) {
            return errText("trace name must match ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$");
          }
          await context.tracing.start({ screenshots: true, snapshots: true, sources: false });
          traceActive = true;
          traceStartedAt = Date.now();
          traceName = rawName;
          return okText(JSON.stringify({ active: true, name: traceName, started_at: traceStartedAt }));
        }
        if (action === "stop") {
          if (!traceActive) return errText("no active trace session");
          if (!context?.tracing || typeof context.tracing.stop !== "function") {
            traceActive = false;
            return errText("context.tracing.stop is unavailable");
          }
          await fs.mkdir(dir, { recursive: true, mode: 0o700 });
          const outPath = path.join(dir, `${traceName}.zip`);
          try {
            await context.tracing.stop({ path: outPath });
          } finally {
            traceActive = false;
          }
          const st = await fs.stat(outPath).catch(() => null);
          const bytes = st ? st.size : 0;
          if (bytes > MAX_TRACE_BYTES) {
            await fs.unlink(outPath).catch(() => {});
            return errText(`trace file (${bytes} bytes) exceeded ${MAX_TRACE_BYTES} byte limit and was discarded`);
          }
          await pruneTraces(dir, resolveTraceMaxFiles(policy));
          return okText(JSON.stringify({
            active: false,
            path: outPath,
            bytes,
            view_hint: `npx playwright show-trace "${outPath}"`,
          }));
        }
        return errText(`unsupported trace_session action: ${action}`);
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
