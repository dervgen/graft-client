(function initGraftBundleGuidance(root) {
  "use strict";

  const BUNDLE_NAMES = Object.freeze({
    bundle_3d: "3D Studio",
    bundle_coding: "Vibe Coding",
    bundle_all: "All-in-One Pro",
  });

  function isSafeUpgradeURL(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (!trimmed || /[\r\n\t\x00]/.test(trimmed)) return "";
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_err) {
      return "";
    }
    if (parsed.username || parsed.password) return "";
    if (parsed.protocol === "https:") return parsed.toString();
    if (parsed.protocol === "http:") {
      const h = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
      if (h === "localhost" || h === "127.0.0.1" || h === "::1") {
        return parsed.toString();
      }
    }
    return "";
  }

  function isPlanLockedObj(obj) {
    return (
      Boolean(obj) &&
      typeof obj === "object" &&
      String(obj.error_code || "").toUpperCase() === "E_SCOPE_DENIED" &&
      String(obj.limited_by || "").toLowerCase() === "plan_locked"
    );
  }

  function parsePlanLockedDenial(payload) {
    if (!payload || typeof payload !== "object") return null;
    let src = null;
    if (isPlanLockedObj(payload)) {
      src = payload;
    } else if (isPlanLockedObj(payload.structuredContent)) {
      src = payload.structuredContent;
    } else if (
      payload._meta &&
      payload._meta.graft &&
      isPlanLockedObj(payload._meta.graft.scope_denial)
    ) {
      src = payload._meta.graft.scope_denial;
    }
    if (!src) return null;
    const requiredBundles = Array.isArray(src.required_bundles)
      ? src.required_bundles
          .map((s) => String(s || "").trim())
          .filter(Boolean)
      : [];
    const activeBundles = Array.isArray(src.active_bundles)
      ? src.active_bundles
          .map((s) => String(s || "").trim())
          .filter(Boolean)
      : [];
    return Object.freeze({
      errorCode: "E_SCOPE_DENIED",
      limitedBy: "plan_locked",
      missingScope: String(src.missing_scope || "").trim(),
      blockedPluginPreset: String(src.blocked_plugin_preset || "").trim(),
      activeBundles: Object.freeze(activeBundles),
      requiredBundles: Object.freeze(requiredBundles),
      upgradeUrl: isSafeUpgradeURL(src.upgrade_url),
    });
  }

  function formatBundleLabel(id) {
    const key = String(id || "").trim().toLowerCase();
    return Object.prototype.hasOwnProperty.call(BUNDLE_NAMES, key)
      ? `${BUNDLE_NAMES[key]} (${key})`
      : String(id || "").trim();
  }

  function formatPlanLockedNotice(denial, tr) {
    if (!denial) return "";
    const target = denial.blockedPluginPreset
      ? `plugin:${denial.blockedPluginPreset}`
      : denial.missingScope || "capability";
    const bundles = denial.requiredBundles.map(formatBundleLabel).join(" / ");
    if (typeof tr === "function") {
      return tr("planLockedNotice", { target, bundles: bundles || "All-in-One Pro" });
    }
    return `Locked by capability bundle (${target}). Unlock with ${bundles || "All-in-One Pro"}.`;
  }

  const exported = Object.freeze({
    BUNDLE_NAMES,
    isSafeUpgradeURL,
    parsePlanLockedDenial,
    formatBundleLabel,
    formatPlanLockedNotice,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftBundleGuidance = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
