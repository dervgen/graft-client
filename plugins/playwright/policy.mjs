// Pure zero-dependency safety policy for @graft-client/plugin-playwright.
// Hard invariant: never automate, navigate, or inspect gemini.google.com or cloud metadata endpoints.

export const DEFAULT_MAX_IMAGE_BYTES = 1572864; // 1.5 MiB default (headroom under 2 MiB wire limit)
export const HARD_MAX_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MiB ceiling matching read_file(mode="image")

const FORBIDDEN_EXACT_HOSTS = new Set([
  "gemini.google.com",
  "bard.google.com",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.169.254",
]);

const FORBIDDEN_HOST_SUFFIXES = [
  ".gemini.google.com",
  ".bard.google.com",
];

const REDIRECT_HOST_RE = /^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$/i;

export function isForbiddenHost(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (FORBIDDEN_EXACT_HOSTS.has(host)) return true;
  if (FORBIDDEN_HOST_SUFFIXES.some((s) => host.endsWith(s))) return true;
  if (REDIRECT_HOST_RE.test(host)) return true;
  return false;
}

export function isLoopbackHost(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  return host === "localhost" || host === "127.0.0.1" || host === "::1";
}

function originMatchesPattern(parsed, pattern) {
  const raw = String(pattern || "").trim();
  if (!raw) return false;
  if (raw.endsWith(":*")) {
    try {
      const base = new URL(raw.slice(0, -2));
      return parsed.protocol === base.protocol && parsed.hostname.toLowerCase() === base.hostname.toLowerCase();
    } catch {
      return false;
    }
  }
  try {
    const allowed = new URL(raw);
    return parsed.origin.toLowerCase() === allowed.origin.toLowerCase();
  } catch {
    return false;
  }
}

export function validateTargetURL(rawUrl, policy = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, reason: "invalid URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { ok: false, reason: `disallowed scheme ${parsed.protocol}` };
  }
  if (isForbiddenHost(parsed.hostname)) {
    return { ok: false, reason: `host ${parsed.hostname} is permanently blocked by plugin policy` };
  }
  const allowedOrigins = Array.isArray(policy.allowed_origins) && policy.allowed_origins.length > 0
    ? policy.allowed_origins
    : ["http://127.0.0.1:*", "http://localhost:*"];
  const matched = allowedOrigins.some((pat) => originMatchesPattern(parsed, pat));
  if (!matched) {
    return { ok: false, reason: `origin ${parsed.origin} is not in allowed_origins` };
  }
  return { ok: true, url: parsed.toString(), origin: parsed.origin, isLoopback: isLoopbackHost(parsed.hostname) };
}

export function redactSensitiveText(input) {
  let text = String(input || "");
  text = text.replace(/(authorization["']?\s*[:=]\s*["']?bearer\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]");
  text = text.replace(/([?&](?:token|access_token|id_token|password|secret|cookie|api_key)=)[^&\s]+/gi, "$1[REDACTED]");
  text = text.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GH_TOKEN]");
  text = text.replace(/\bglpat-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_GL_TOKEN]");
  text = text.replace(/\bgagt1_[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_AGENT_TOKEN]");
  return text;
}

export function checkImageBudget(byteLength, configuredMax = DEFAULT_MAX_IMAGE_BYTES) {
  const cap = Math.min(
    HARD_MAX_IMAGE_BYTES,
    Number.isFinite(configuredMax) && configuredMax > 0 ? Math.floor(configuredMax) : DEFAULT_MAX_IMAGE_BYTES,
  );
  if (!Number.isFinite(byteLength) || byteLength <= 0) {
    return { ok: false, reason: "empty image buffer", cap };
  }
  if (byteLength > cap) {
    return { ok: false, reason: `image size ${byteLength} exceeds max_image_bytes ${cap}`, cap };
  }
  return { ok: true, cap };
}
