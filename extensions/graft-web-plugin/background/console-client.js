(function initGraftConsoleClient(root) {
  "use strict";

  // Strictly isolated optional client for user-paired graft-server control planes.
  // Content scripts (content/content.js, content/page-bridge.js) MUST NEVER load
  // or call this module and remain 100% network-free with zero RPC interception.
  const PROTOCOL_VERSION = "2026-12-21";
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

  function effectiveRiskTierForAgent(toolName, baseTier, sandboxTier) {
    if (toolName === "github_merge_pr" || toolName === "colab_apply") {
      return "C";
    }
    if (toolName !== "run_command") {
      return baseTier || "A";
    }
    return typeof sandboxTier === "string" && Object.hasOwn(SANDBOX_RUN_CMD_TIER, sandboxTier)
      ? SANDBOX_RUN_CMD_TIER[sandboxTier]
      : "C";
  }

  async function requestJSON(fetchFn, baseURL, method, path, token, body) {
    const origin = validateConsoleOrigin(baseURL);
    const headers = {
      Accept: "application/json",
      "X-Graft-Protocol": PROTOCOL_VERSION,
    };
    if (token) {
      headers.Authorization = `Bearer ${token}`;
    }
    const init = { method, headers };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    const resp = await fetchFn(`${origin}${path}`, init);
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
  }

  function createConsoleClient(fetchImpl) {
    const fetchFn = fetchImpl || globalThis.fetch.bind(globalThis);
    return {
      protocolVersion: PROTOCOL_VERSION,
      startDevicePairing: (baseURL, name) =>
        requestJSON(fetchFn, baseURL, "POST", "/api/v1/plugin/device/code", "", {
          name: name || "graft-web-plugin",
          requested_scopes: ["plugin:read", "plugin:control", "plugin:policy"],
        }),
      pollDeviceToken: (baseURL, deviceCode) =>
        requestJSON(fetchFn, baseURL, "POST", "/api/v1/plugin/device/token", "", {
          device_code: deviceCode,
        }),
      fetchSnapshot: (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/snapshot", token),
      cancelCall: (baseURL, token, callId, reason) =>
        requestJSON(fetchFn, baseURL, "POST", `/api/v1/plugin/calls/${encodeURIComponent(callId)}/cancel`, token, {
          reason: reason || "plugin_user_kill",
        }),
      decideApproval: (baseURL, token, approvalId, decision, reason) =>
        requestJSON(fetchFn, baseURL, "POST", `/api/v1/plugin/approvals/${encodeURIComponent(approvalId)}/decide`, token, {
          decision,
          reason: reason || "",
        }),
      getPolicy: (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/policy", token),
      putPolicy: (baseURL, token, expectedRevision, policy) =>
        requestJSON(fetchFn, baseURL, "PUT", "/api/v1/plugin/policy", token, {
          expected_revision: expectedRevision,
          policy,
        }),
      getCatalog: (baseURL, token) =>
        requestJSON(fetchFn, baseURL, "GET", "/api/v1/plugin/catalog", token),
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
