// Pure zero-dependency safety policy for @graft-client/plugin-playwright.
// Hard invariant: never automate, navigate, or inspect gemini.google.com or cloud metadata endpoints.

export const DEFAULT_MAX_IMAGE_BYTES = 1572864; // 1.5 MiB default (headroom under 2 MiB wire limit)
export const HARD_MAX_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MiB ceiling matching read_file(mode="image")
export const MAX_POINTER_STEPS = 60;
export const MAX_POINTER_DELAY_MS = 100;
export const MAX_POINTER_TOTAL_DELAY_MS = 6000;
export const MIN_PERF_SAMPLE_MS = 100;
export const MAX_PERF_SAMPLE_MS = 2000;
export const DEFAULT_TRACE_MAX_FILES = 10;
export const MAX_TRACE_FILES = 50;
export const MAX_TRACE_BYTES = 32 * 1024 * 1024;
export const MIN_DEVICE_SCALE_FACTOR = 0.5;
export const MAX_DEVICE_SCALE_FACTOR = 3.0;

const FORBIDDEN_EXACT_HOSTS = new Set([
  "gemini.google.com",
  "bard.google.com",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.169.254",
  "100.100.100.200",
  "168.63.129.16",
  "0.0.0.0",
]);

const FORBIDDEN_HOST_SUFFIXES = [
  ".gemini.google.com",
  ".bard.google.com",
  ".metadata.google.internal",
  ".metadata.goog",
];

const REDIRECT_HOST_RE = /^oauth-redirect(?:-[a-z0-9-]+)?\.googleusercontent\.com$/i;
const DEFAULT_ALLOWED_ORIGINS = [
  "http://127.0.0.1:*",
  "http://localhost:*",
  "http://[::1]:*",
];

function normalizeHost(hostname) {
  return String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
}

function parseIPv4Part(part) {
  if (!part) return null;
  if (/^0x[0-9a-f]+$/i.test(part)) return Number.parseInt(part.slice(2), 16);
  if (/^0[0-7]+$/.test(part)) return Number.parseInt(part, 8);
  if (/^(?:0|[1-9][0-9]*)$/.test(part)) return Number.parseInt(part, 10);
  return null;
}

function parseIPv4Int(host) {
  const parts = host.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  const nums = [];
  for (const part of parts) {
    const val = parseIPv4Part(part);
    if (val === null || !Number.isFinite(val) || val < 0) return null;
    nums.push(val);
  }
  for (let i = 0; i < nums.length - 1; i += 1) {
    if (nums[i] > 255) return null;
  }
  const lastMax = 2 ** (8 * (5 - nums.length)) - 1;
  if (nums[nums.length - 1] > lastMax) return null;
  let out = 0;
  for (let i = 0; i < nums.length - 1; i += 1) {
    out += nums[i] * (2 ** (8 * (3 - i)));
  }
  out += nums[nums.length - 1];
  return out >>> 0;
}

function isForbiddenIPv4Int(n) {
  const u = n >>> 0;
  const a = (u >>> 24) & 0xff;
  const b = (u >>> 16) & 0xff;
  const c = (u >>> 8) & 0xff;
  const d = u & 0xff;
  if (a === 0) return true; // 0.0.0.0/8 unspecified
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / IMDS
  if (a === 100 && b === 100 && c === 100 && d === 200) return true; // Alibaba Cloud IMDS
  if (a === 168 && b === 63 && c === 129 && d === 16) return true; // Azure WireServer
  if (a >= 224) return true; // multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
  return false;
}

function parseIPv6(host) {
  const zoneIdx = host.indexOf("%");
  const raw = zoneIdx === -1 ? host : host.slice(0, zoneIdx);
  if (!raw.includes(":")) return null;

  const dblIdx = raw.indexOf("::");
  if (dblIdx !== -1 && raw.indexOf("::", dblIdx + 1) !== -1) return null;

  const splitSide = (side) => (side === "" ? [] : side.split(":"));
  let left = [];
  let right = [];
  if (dblIdx !== -1) {
    left = splitSide(raw.slice(0, dblIdx));
    right = splitSide(raw.slice(dblIdx + 2));
  } else {
    left = splitSide(raw);
  }

  // Handle embedded dotted-quad IPv4 suffix (e.g. ::ffff:169.254.169.254).
  const tail = right.length > 0 ? right : left;
  if (tail.length > 0 && tail[tail.length - 1].includes(".")) {
    const v4Str = tail.pop();
    const v4 = parseIPv4Int(v4Str);
    if (v4 === null) return null;
    tail.push(((v4 >>> 16) & 0xffff).toString(16));
    tail.push((v4 & 0xffff).toString(16));
  }

  const parseGroups = (groups) => {
    const out = [];
    for (const g of groups) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  const leftNums = parseGroups(left);
  const rightNums = parseGroups(right);
  if (leftNums === null || rightNums === null) return null;

  if (dblIdx !== -1) {
    const missing = 8 - (leftNums.length + rightNums.length);
    if (missing < 1) return null;
    return [...leftNums, ...new Array(missing).fill(0), ...rightNums];
  }
  if (leftNums.length !== 8) return null;
  return leftNums;
}

function isLoopbackIPv6(words) {
  return (
    words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0 &&
    words[4] === 0 && words[5] === 0 && words[6] === 0 && words[7] === 1
  );
}

function isForbiddenIPv6(words) {
  const isAllZeroPrefix96 =
    words[0] === 0 && words[1] === 0 && words[2] === 0 &&
    words[3] === 0 && words[4] === 0 && words[5] === 0;
  // Unspecified :: and IPv4-compatible ::/96 (exempt loopback ::1).
  if (isAllZeroPrefix96) {
    return !isLoopbackIPv6(words);
  }
  // IPv4-mapped ::ffff:0:0/96 unwrapped to IPv4 rules.
  if (
    words[0] === 0 && words[1] === 0 && words[2] === 0 &&
    words[3] === 0 && words[4] === 0 && words[5] === 0xffff
  ) {
    const v4 = ((words[6] << 16) | words[7]) >>> 0;
    return isForbiddenIPv4Int(v4);
  }
  // IPv4-translated ::ffff:0:0:0/96 unwrapped to IPv4 rules.
  if (
    words[0] === 0 && words[1] === 0 && words[2] === 0 &&
    words[3] === 0 && words[4] === 0xffff && words[5] === 0
  ) {
    const v4 = ((words[6] << 16) | words[7]) >>> 0;
    return isForbiddenIPv4Int(v4);
  }
  // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) prefixes.
  if (
    words[0] === 0x0064 && words[1] === 0xff9b &&
    ((words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) || words[2] === 1)
  ) {
    return true;
  }
  // 6to4 (2002::/16) and Teredo (2001::/32).
  if (words[0] === 0x2002) return true;
  if (words[0] === 0x2001 && words[1] === 0x0000) return true;
  // Site-local fec0::/10 and multicast ff00::/8.
  if ((words[0] & 0xffc0) === 0xfec0) return true;
  if ((words[0] & 0xff00) === 0xff00) return true;
  // Unique Local Addresses fc00::/7 (incl. AWS IPv6 IMDS fd00:ec2::254).
  if ((words[0] & 0xfe00) === 0xfc00) return true;
  // Link-local fe80::/10.
  if ((words[0] & 0xffc0) === 0xfe80) return true;
  return false;
}

export function isForbiddenHost(hostname) {
  const host = normalizeHost(hostname);
  if (!host) return true;
  if (FORBIDDEN_EXACT_HOSTS.has(host)) return true;
  if (FORBIDDEN_HOST_SUFFIXES.some((s) => host.endsWith(s))) return true;
  if (REDIRECT_HOST_RE.test(host)) return true;
  const v4 = parseIPv4Int(host);
  if (v4 !== null) return isForbiddenIPv4Int(v4);
  const v6 = parseIPv6(host);
  if (v6 !== null) return isForbiddenIPv6(v6);
  return false;
}

export function isLoopbackHost(hostname) {
  const host = normalizeHost(hostname);
  if (!host) return false;
  if (host === "localhost") return true;
  const v4 = parseIPv4Int(host);
  if (v4 !== null) return ((v4 >>> 24) & 0xff) === 127;
  const v6 = parseIPv6(host);
  if (v6 !== null) return isLoopbackIPv6(v6);
  return false;
}

function originMatchesPattern(parsed, pattern) {
  const raw = String(pattern || "").trim();
  if (!raw) return false;
  if (raw.endsWith(":*")) {
    const baseRaw = raw.slice(0, -2);
    const schemeEnd = baseRaw.indexOf("://");
    if (schemeEnd === -1) return false;
    const authority = baseRaw.slice(schemeEnd + 3);
    if (!authority || /[@/?#]/.test(authority)) return false;
    if (authority.startsWith("[")) {
      const closeIdx = authority.indexOf("]");
      if (closeIdx === -1 || closeIdx !== authority.length - 1) return false;
    } else if (authority.includes(":")) {
      return false;
    }
    try {
      const base = new URL(baseRaw);
      if (
        base.port || base.username || base.password ||
        base.search || base.hash || (base.pathname && base.pathname !== "/")
      ) {
        return false;
      }
      return parsed.protocol === base.protocol && normalizeHost(parsed.hostname) === normalizeHost(base.hostname);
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
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "embedded URL credentials are forbidden" };
  }
  if (isForbiddenHost(parsed.hostname)) {
    return { ok: false, reason: `host ${normalizeHost(parsed.hostname)} is permanently blocked by plugin policy` };
  }
  const allowedOrigins = Array.isArray(policy.allowed_origins) && policy.allowed_origins.length > 0
    ? policy.allowed_origins
    : DEFAULT_ALLOWED_ORIGINS;
  const matched = allowedOrigins.some((pat) => originMatchesPattern(parsed, pat));
  if (!matched) {
    return { ok: false, reason: `origin ${parsed.origin} is not in allowed_origins` };
  }
  return { ok: true, url: parsed.toString(), origin: parsed.origin, isLoopback: isLoopbackHost(parsed.hostname) };
}

function collectSecretVariants(secret) {
  const variants = new Set([secret]);
  const uriEncoded = encodeURIComponent(secret);
  variants.add(uriEncoded);
  if (secret.includes(" ")) {
    variants.add(uriEncoded.replace(/%20/g, "+"));
  }
  if (typeof Buffer !== "undefined") {
    const b64 = Buffer.from(secret, "utf8").toString("base64");
    variants.add(b64);
    const b64Url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    if (b64Url) variants.add(b64Url);
  }
  return [...variants].filter((v) => v.length >= 3);
}

export function redactSensitiveText(input, extraSecrets = []) {
  let text = String(input || "");
  const replacements = new Set();
  for (const secret of extraSecrets) {
    if (typeof secret === "string" && secret.length >= 3) {
      for (const variant of collectSecretVariants(secret)) {
        replacements.add(variant);
      }
    }
  }
  for (const variant of [...replacements].sort((a, b) => b.length - a.length)) {
    text = text.split(variant).join("[REDACTED_SECRET]");
  }
  text = text.replace(/(authorization["']?\s*[:=]\s*["']?(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]+/gi, "$1[REDACTED]");
  text = text.replace(/((?:set-)?cookie["']?\s*:\s*["']?)[^\r\n"']+/gi, "$1[REDACTED]");
  text = text.replace(/(x-api-key["']?\s*[:=]\s*["']?)[^\s"',;]+/gi, "$1[REDACTED]");
  text = text.replace(/("(?:password|token|access_token|id_token|refresh_token|client_secret|secret|api_key|apiKey|authorization|cookie|set-cookie|x-api-key)"\s*:\s*")((?:\\.|[^"\\])*)(")/gi, "$1[REDACTED]$3");
  text = text.replace(/([?&](?:token|access_token|id_token|refresh_token|client_secret|password|secret|cookie|api_key|code|sid|sig|x-amz-signature)=)[^&\s"'#]+/gi, "$1[REDACTED]");
  text = text.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GH_TOKEN]");
  text = text.replace(/\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, "[REDACTED_GH_TOKEN]");
  text = text.replace(/\bglpat-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_GL_TOKEN]");
  text = text.replace(/\bgagt1_[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_AGENT_TOKEN]");
  text = text.replace(/\bgplg1_[A-Za-z0-9_-]{12,}\b/g, "[REDACTED_PLUGIN_TOKEN]");
  text = text.replace(/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]");
  text = text.replace(/\bAIza[0-9A-Za-z_-]{35}\b/g, "[REDACTED_GOOGLE_KEY]");
  text = text.replace(/\bsk-[A-Za-z0-9_-]{20,}\b/g, "[REDACTED_API_KEY]");
  text = text.replace(/\bxoxb-[A-Za-z0-9-]{20,}\b/g, "[REDACTED_SLACK_TOKEN]");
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

const VALID_CREDENTIAL_REF_RE = /^[A-Z][A-Z0-9_]{1,63}$/;
const CREDENTIAL_REF_AUTO_PREFIX = "GRAFT_PLAYWRIGHT_CRED_";

export function validateCredentialRef(name, policy = {}) {
  const ref = String(name || "").trim();
  if (!VALID_CREDENTIAL_REF_RE.test(ref)) {
    return { ok: false, reason: "credential_ref must match ^[A-Z][A-Z0-9_]{1,63}$" };
  }
  const allowlist = Array.isArray(policy.allowed_credential_refs)
    ? new Set(policy.allowed_credential_refs.map((s) => String(s || "").trim()))
    : new Set();
  if (!ref.startsWith(CREDENTIAL_REF_AUTO_PREFIX) && !allowlist.has(ref)) {
    return { ok: false, reason: `credential_ref ${ref} is not allowlisted (use ${CREDENTIAL_REF_AUTO_PREFIX}* or configure allowed_credential_refs)` };
  }
  return { ok: true, ref };
}

function isPrivateOrLoopbackIPv4Int(n) {
  const u = n >>> 0;
  const a = (u >>> 24) & 0xff;
  const b = (u >>> 16) & 0xff;
  const c = (u >>> 8) & 0xff;
  if (isForbiddenIPv4Int(u)) return true;
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15
  if (a === 127) return true; // loopback DNS rebinding
  if (a === 10) return true; // RFC1918
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  return false;
}

function isForbiddenResolvedIP(ip) {
  const v4 = parseIPv4Int(ip);
  if (v4 !== null) return isPrivateOrLoopbackIPv4Int(v4);
  const v6 = parseIPv6(ip);
  if (v6 !== null) {
    if (isLoopbackIPv6(v6)) return true;
    const isMapped =
      v6[0] === 0 && v6[1] === 0 && v6[2] === 0 &&
      v6[3] === 0 && v6[4] === 0 && v6[5] === 0xffff;
    const isTranslated =
      v6[0] === 0 && v6[1] === 0 && v6[2] === 0 &&
      v6[3] === 0 && v6[4] === 0xffff && v6[5] === 0;
    if (isMapped || isTranslated) {
      return isPrivateOrLoopbackIPv4Int(((v6[6] << 16) | v6[7]) >>> 0);
    }
    return isForbiddenIPv6(v6);
  }
  return true;
}

export function validateCDPEndpoint(rawUrl) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || "").trim());
  } catch {
    return { ok: false, reason: "invalid cdp_endpoint URL" };
  }
  if (parsed.protocol !== "http:") {
    return { ok: false, reason: `cdp_endpoint must use http:// loopback (got ${parsed.protocol})` };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, reason: "cdp_endpoint must not contain credentials" };
  }
  if (parsed.search || parsed.hash || (parsed.pathname && parsed.pathname !== "/")) {
    return { ok: false, reason: "cdp_endpoint must not contain path, query, or fragment" };
  }
  if (isForbiddenHost(parsed.hostname) || !isLoopbackHost(parsed.hostname)) {
    return { ok: false, reason: `cdp_endpoint host ${normalizeHost(parsed.hostname)} must be loopback (127.0.0.1, localhost, or ::1)` };
  }
  const portNum = Number.parseInt(parsed.port, 10);
  if (!parsed.port || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
    return { ok: false, reason: "cdp_endpoint must specify an explicit port (1..65535)" };
  }
  return { ok: true, url: parsed.origin, port: portNum };
}

export function validateCDPPageURL(rawUrl, policy = {}) {
  const raw = String(rawUrl || "").trim();
  if (raw.startsWith("file://")) {
    if (policy.allow_cdp_file_urls !== true) {
      return { ok: false, reason: "file:// page access requires local allow_cdp_file_urls=true" };
    }
    let decodedRaw = raw;
    try {
      decodedRaw = decodeURIComponent(raw);
    } catch {
      return { ok: false, reason: "malformed percent-encoding in file:// URL" };
    }
    if (raw.includes("..") || decodedRaw.includes("..")) {
      return { ok: false, reason: "file:// path traversal is forbidden" };
    }
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      return { ok: false, reason: "invalid file:// URL" };
    }
    if (parsed.protocol !== "file:" || (parsed.hostname && !isLoopbackHost(parsed.hostname))) {
      return { ok: false, reason: "remote UNC file:// URLs are forbidden" };
    }
    return { ok: true, url: parsed.toString(), origin: "file://", isLoopback: true };
  }
  return validateTargetURL(raw, policy);
}

export function sanitizeNetworkURL(rawUrl, extraSecrets = []) {
  const raw = String(rawUrl || "").trim();
  if (!raw) return "";
  try {
    const parsed = new URL(raw);
    parsed.username = "";
    parsed.password = "";
    return redactSensitiveText(parsed.toString(), extraSecrets);
  } catch {
    return redactSensitiveText(raw, extraSecrets);
  }
}

export async function resolveAndValidateTargetURL(rawUrl, policy = {}, lookupAll = null) {
  const base = validateTargetURL(rawUrl, policy);
  if (!base.ok) return base;
  const parsed = new URL(base.url);
  const host = normalizeHost(parsed.hostname);
  if (parseIPv4Int(host) !== null || parseIPv6(host) !== null || host === "localhost") {
    return base;
  }
  if (typeof lookupAll !== "function") {
    return base;
  }
  let addrs;
  try {
    addrs = await lookupAll(host);
  } catch {
    return { ok: false, reason: `failed to resolve host ${host}` };
  }
  if (!Array.isArray(addrs) || addrs.length === 0) {
    return { ok: false, reason: `host ${host} resolved to no IP addresses` };
  }
  for (const entry of addrs) {
    const ip = typeof entry === "string" ? entry : entry?.address;
    if (!ip || isForbiddenResolvedIP(ip)) {
      return { ok: false, reason: `host ${host} resolved to forbidden IP ${ip || "unknown"}` };
    }
  }
  return { ...base, resolvedIPs: addrs.map((e) => (typeof e === "string" ? e : e.address)) };
}
