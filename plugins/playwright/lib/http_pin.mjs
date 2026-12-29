// DNS-pinned HTTP helpers and formatting utilities for @graft-client/plugin-playwright.
import http from "node:http";
import https from "node:https";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_TRACE_MAX_FILES,
  MAX_TRACE_FILES,
} from "../policy.mjs";
import { MAX_PINNED_RESPONSE_BYTES } from "./schemas.mjs";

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

export function parseConfigEnv(rawEnv = process.env.GRAFT_PLUGIN_CONFIG) {
  try {
    const raw = rawEnv || "{}";
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

export function okText(text) {
  return { content: [{ type: "text", text }] };
}

export function errText(text) {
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

export function classifyConsoleCategory(level, text) {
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

export function defaultTraceDir(policy, env) {
  if (typeof policy.trace_dir === "string" && policy.trace_dir.trim()) {
    return path.resolve(policy.trace_dir.trim());
  }
  if (typeof env.GRAFT_PLUGIN_DATA_DIR === "string" && env.GRAFT_PLUGIN_DATA_DIR.trim()) {
    return path.join(path.resolve(env.GRAFT_PLUGIN_DATA_DIR.trim()), "artifacts", "playwright-traces");
  }
  const pluginDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
  return path.resolve(pluginDir, "..", "..", "artifacts", "playwright-traces");
}

export function resolveTraceMaxFiles(policy) {
  const raw = Number(policy.trace_max_files);
  if (Number.isInteger(raw) && raw >= 1 && raw <= MAX_TRACE_FILES) {
    return raw;
  }
  return DEFAULT_TRACE_MAX_FILES;
}

