// MCP tool schemas and argument validators for @graft-client/plugin-playwright.
import {
  MAX_DEVICE_SCALE_FACTOR,
  MAX_PERF_SAMPLE_MS,
  MAX_POINTER_DELAY_MS,
  MAX_POINTER_STEPS,
  MAX_POINTER_TOTAL_DELAY_MS,
  MIN_DEVICE_SCALE_FACTOR,
  MIN_PERF_SAMPLE_MS,
} from "../policy.mjs";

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

export const DEFAULT_ACTION_TIMEOUT_MS = 30000;
export const MAX_CONSOLE_ENTRIES = 200;
export const MAX_NETWORK_ENTRIES = 200;
export const MAX_SNAPSHOT_BYTES = 512 * 1024;
export const MAX_PINNED_RESPONSE_BYTES = 16 * 1024 * 1024;
export const MAX_KEYBOARD_TEXT_LEN = 4096;
export const MAX_WHEEL_DELTA = 10000;
export const VALID_MODIFIER_SET = new Set(MODIFIER_ENUM);
export const VALID_BUTTON_SET = new Set(BUTTON_ENUM);
export const SAFE_TRACE_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/;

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

