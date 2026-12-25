(function initGraftConsoleClient(root) {
  "use strict";

  // Strictly isolated optional client for user-paired graft-server control planes.
  // Content scripts (content/content.js, content/page-bridge.js) MUST NEVER load
  // or call this module and remain 100% network-free with zero RPC interception.
  const PROTOCOL_VERSION = "2026-12-21";
  const DEFAULT_TIMEOUT_MS = 15000;
  const VALID_TIERS = new Set(["A", "B", "C"]);
  const VALID_APPROVAL_DECISIONS = new Set(["allow", "deny"]);
  const SANDBOX_RUN_CMD_TIER = Object.freeze({
    linux_bwrap: "A",
    windows_wsl2_bwrap: "A",
    macos_seatbelt: "B",
    windows_appcontainer_job: "B",
    windows_job_restricted: "B",
    unsandboxed_trusted: "C",
  });

  function isLoopbackHostname(hostname) {
    const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "");
    return h === "localhost" || h === "127.0.0.1" || h === "::1";
  }

  function validateConsoleOrigin(raw) {
    if (typeof raw !== "string") {
      throw new Error("Console URL must be a string");
    }
    const trimmed = raw.trim().replace(/\/+$/, "");
    if (!trimmed) {
      throw new Error("Console URL is required");
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      throw new Error("Invalid console URL");
    }
    if (parsed.username || parsed.password || parsed.search || parsed.hash) {
      throw new Error("Console URL must not include credentials, query, or fragment");
    }
    if (parsed.protocol === "http:" && !isLoopbackHostname(parsed.hostname)) {
      throw new Error("Console URL must use https:// (http:// allowed on loopback only)");
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("Unsupported console URL scheme");
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, "");
  }

  const SANDBOX_EXEC_TOOLS = new Set([
    "run_command",
    "run_tests",
    "run_check",
    "format_code",
    "build_project",
    "run_recipe",
    "manage_deps",
    "run_custom",
  ]);
  const TIER_RANK = { A: 1, B: 2, C: 3 };

  function effectiveRiskTierForAgent(toolName, baseTier, sandboxTier) {
    if (toolName === "github_merge_pr" || toolName === "colab_apply" || toolName === "package_publish") {
      return "C";
    }
    const safeBase = typeof baseTier === "string" && VALID_TIERS.has(baseTier) ? baseTier : "C";
    if (!SANDBOX_EXEC_TOOLS.has(toolName)) {
      return safeBase;
    }
    const sbTier = typeof sandboxTier === "string" && Object.hasOwn(SANDBOX_RUN_CMD_TIER, sandboxTier)
      ? SANDBOX_RUN_CMD_TIER[sandboxTier]
      : "C";
    return TIER_RANK[sbTier] > TIER_RANK[safeBase] ? sbTier : safeBase;
  }

  function requireNonEmpty(value, label) {
    if (typeof value !== "string" || !value.trim()) {
      throw new Error(`${label} is required`);
    }
    return value.trim();
  }

  async function requestJSON(fetchFn, baseURL, method, path, token, body, options = {}) {
    const origin = validateConsoleOrigin(baseURL);
    if (options.requireAuth) {
      requireNonEmpty(token, "Bearer token");
    }
    const headers = {
      Accept: "application/json",
      "X-Graft-Protocol": PROTOCOL_VERSION,
    };
    if (options.clientVersion) {
      headers["X-Graft-Client-Version"] = String(options.clientVersion);
    }
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const init = {
      method,
      headers,
      redirect: "error",
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const timeoutMs =
      typeof options.timeoutMs === "number" && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_TIMEOUT_MS;
    const controller = typeof AbortController === "function" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
    if (controller) {
      init.signal = controller.signal;
    }
    let resp;
    try {
      resp = await fetchFn(`${origin}${path}`, init);
      const text = await resp.text();
      let parsed = null;
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch (_err) {
          parsed = null;
        }
      }
      if (!resp.ok) {
        const msg = (parsed && (parsed.message || parsed.error)) || `HTTP ${resp.status}`;
        const err = new Error(msg);
        err.status = resp.status;
        err.code = parsed && parsed.code ? parsed.code : "";
        throw err;
      }
      return parsed;
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  }

  function createConsoleClient(fetchImpl, options = {}) {
    const defaultFetch =
      typeof globalThis.fetch === "function" ? globalThis.fetch.bind(globalThis) : null;
    const fetchFn = fetchImpl || defaultFetch;
    if (typeof fetchFn !== "function") {
      throw new Error("fetch implementation is required");
    }
    const reqOpts = (requireAuth) => ({
      requireAuth,
      clientVersion: options.clientVersion || "",
      timeoutMs: options.timeoutMs,
    });
    return {
      protocolVersion: PROTOCOL_VERSION,
      startDevicePairing: async (baseURL, name) =>
        requestJSON(
          fetchFn,
          baseURL,
          "POST",
          "/api/v1/plugin/device/code",
          "",
          {
            name: name || "graft-web-plugin",
            requested_scopes: ["plugin:read", "plugin:control", "plugin:policy"],
          },
          reqOpts(false),
        ),
      pollDeviceToken: async (baseURL, deviceCode) =>
        requestJSON(
          fetchFn,
          baseURL,
          "POST",
          "/api/v1/plugin/device/token",
          "",
          { device_code: requireNonEmpty(deviceCode, "device_code") },
          reqOpts(false),
        ),
      fetchSnapshot: async (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/snapshot", token, undefined, reqOpts(true)),
      cancelCall: async (baseURL, token, callId, reason) =>
        requestJSON(
          fetchFn,
          baseURL,
          "POST",
          `/api/v1/plugin/calls/${encodeURIComponent(requireNonEmpty(callId, "call_id"))}/cancel`,
          token,
          { reason: reason || "plugin_user_kill" },
          reqOpts(true),
        ),
      decideApproval: async (baseURL, token, approvalId, decision, reason) => {
        if (typeof decision !== "string" || !VALID_APPROVAL_DECISIONS.has(decision)) {
          throw new Error("decision must be 'allow' or 'deny'");
        }
        return requestJSON(
          fetchFn,
          baseURL,
          "POST",
          `/api/v1/plugin/approvals/${encodeURIComponent(requireNonEmpty(approvalId, "approval_id"))}/decide`,
          token,
          { decision, reason: reason || "" },
          reqOpts(true),
        );
      },
      getPolicy: async (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/policy", token, undefined, reqOpts(true)),
      putPolicy: async (baseURL, token, expectedRevision, policy) =>
        requestJSON(
          fetchFn,
          baseURL,
          "PUT",
          "/api/v1/plugin/policy",
          token,
          { expected_revision: expectedRevision, policy },
          reqOpts(true),
        ),
      getCatalog: async (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/catalog", token, undefined, reqOpts(true)),
    };
  }

  const api = Object.freeze({
    PROTOCOL_VERSION,
    SANDBOX_RUN_CMD_TIER,
    validateConsoleOrigin,
    effectiveRiskTierForAgent,
    createConsoleClient,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.GraftConsoleClient = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
