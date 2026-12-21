(function initWebAntigravityModes(root) {
  "use strict";

  const toolsMod =
    typeof module !== "undefined" && module.exports && typeof require === "function"
      ? require("./tools.js")
      : root.WebAntigravityTools;

  if (!toolsMod) {
    throw new Error("WebAntigravityTools must be loaded before WebAntigravityModes");
  }

  const CID_RE = /^[A-Za-z0-9_-]{4,128}$/;
  const RESERVED_KEYS = new Set(["__proto__", "constructor", "prototype"]);
  const PATH_CID_RE = /^(?:(\/u\/\d+))?\/app\/([A-Za-z0-9_-]{4,128})(?:\/|$)/;
  const CONV_MODES = Object.freeze(["inherit", "review", "ask", "auto", "turbo"]);
  const MAX_CONVERSATIONS = 100;

  // Four Antigravity-style permission modes mapped onto graft A/B/C risk tiers.
  // Tier C (github_merge_pr, colab_apply) remains OFF in every preset unless explicitly unlocked.
  const MODE_PRESETS = Object.freeze({
    review: Object.freeze({
      id: "review",
      tiers: Object.freeze({ A: false, B: false, C: false }),
      forceSingle: false,
      autoWatch: false,
      allowKeepalive: false,
      reviewMode: true,
    }),
    ask: Object.freeze({
      id: "ask",
      tiers: Object.freeze({ A: true, B: false, C: false }),
      forceSingle: true,
      autoWatch: false,
      allowKeepalive: true,
      reviewMode: false,
    }),
    auto: Object.freeze({
      id: "auto",
      tiers: Object.freeze({ A: true, B: false, C: false }),
      forceSingle: false,
      autoWatch: false,
      allowKeepalive: true,
      reviewMode: false,
    }),
    turbo: Object.freeze({
      id: "turbo",
      tiers: Object.freeze({ A: true, B: true, C: false }),
      forceSingle: false,
      autoWatch: true,
      allowKeepalive: true,
      reviewMode: false,
    }),
  });

  function isValidConversationId(cid) {
    return typeof cid === "string" && CID_RE.test(cid) && !RESERVED_KEYS.has(cid);
  }

  function extractConversationInfo(rawUrlOrId) {
    if (typeof rawUrlOrId !== "string") return null;
    const trimmed = rawUrlOrId.trim();
    if (!trimmed) return null;

    if (isValidConversationId(trimmed)) {
      return { cid: trimmed, accountPrefix: "", url: `https://gemini.google.com/app/${trimmed}` };
    }
    if (trimmed.startsWith("//")) {
      return null;
    }

    let parsed;
    if (trimmed.startsWith("/")) {
      try {
        parsed = new URL(trimmed, "https://gemini.google.com");
      } catch (_err) {
        return null;
      }
      if (parsed.origin !== "https://gemini.google.com") {
        return null;
      }
    } else {
      try {
        parsed = new URL(trimmed);
      } catch (_err) {
        return null;
      }
      if (parsed.origin !== "https://gemini.google.com") {
        return null;
      }
    }

    const match = parsed.pathname.match(PATH_CID_RE);
    if (!match) return null;
    const accountPrefix = match[1] || "";
    const cid = match[2];
    if (!isValidConversationId(cid)) return null;
    return {
      cid,
      accountPrefix,
      url: `https://gemini.google.com${accountPrefix}/app/${cid}`,
    };
  }

  function extractConversationId(rawUrlOrId) {
    const info = extractConversationInfo(rawUrlOrId);
    return info ? info.cid : "";
  }

  function sanitizeConversationTitle(raw) {
    if (typeof raw !== "string") return "";
    const stripped = raw
      .replace(/\s*[-–—|]\s*Google\s+Gemini\s*$/i, "")
      .replace(/\s+/g, " ")
      .trim();
    if (!stripped || /^(?:Google\s+Gemini|Gemini)$/i.test(stripped)) {
      return "";
    }
    return stripped.slice(0, 120);
  }

  function normalizeConversationEntry(cid, raw) {
    if (!isValidConversationId(cid)) return null;
    const src = raw && typeof raw === "object" ? raw : {};
    const mode = CONV_MODES.includes(src.mode) ? src.mode : "inherit";
    const info = extractConversationInfo(src.url || "");
    const accountPrefix =
      info && info.cid === cid
        ? info.accountPrefix
        : typeof src.accountPrefix === "string" && /^\/u\/\d+$/.test(src.accountPrefix)
          ? src.accountPrefix
          : "";
    const url = `https://gemini.google.com${accountPrefix}/app/${cid}`;
    const updatedMs = typeof src.updatedAt === "string" ? Date.parse(src.updatedAt) : Number.NaN;
    return {
      cid,
      title: sanitizeConversationTitle(src.title || ""),
      mode,
      watched: src.watched === true,
      accountPrefix,
      url,
      updatedAt: Number.isFinite(updatedMs) ? new Date(updatedMs).toISOString() : new Date(0).toISOString(),
    };
  }

  function normalizeConversations(raw) {
    const out = {};
    if (!raw || typeof raw !== "object") return out;
    const entries = [];
    for (const [cid, val] of Object.entries(raw)) {
      const normalized = normalizeConversationEntry(cid, val);
      if (normalized) entries.push(normalized);
    }
    // Keep all watched/explicit-mode conversations first, then most recently updated.
    entries.sort((a, b) => {
      const aPinned = a.watched || a.mode !== "inherit" ? 1 : 0;
      const bPinned = b.watched || b.mode !== "inherit" ? 1 : 0;
      if (aPinned !== bPinned) return bPinned - aPinned;
      return b.updatedAt.localeCompare(a.updatedAt);
    });
    for (const entry of entries.slice(0, MAX_CONVERSATIONS)) {
      out[entry.cid] = entry;
    }
    return out;
  }

  function resolveEffectivePolicy(rawSettings, cid, rawConversations) {
    const settings = toolsMod.normalizeSettings(rawSettings);
    const conv =
      cid &&
      rawConversations &&
      typeof rawConversations === "object" &&
      Object.hasOwn(rawConversations, cid) &&
      rawConversations[cid]
        ? normalizeConversationEntry(cid, rawConversations[cid])
        : null;

    const isOverride = Boolean(conv && conv.mode !== "inherit");
    const mode = isOverride ? conv.mode : settings.defaultMode;
    const preset = Object.hasOwn(MODE_PRESETS, mode) ? MODE_PRESETS[mode] : MODE_PRESETS.auto;
    const watched = Boolean((conv && conv.watched) || preset.autoWatch);

    const tiers = {
      A: preset.tiers.A,
      B: preset.tiers.B,
      C: preset.tiers.C,
    };

    // Review mode is an unconditional per-conversation kill-switch.
    if (!preset.reviewMode) {
      for (const tier of toolsMod.VALID_TIERS) {
        if (Object.hasOwn(settings.tierOverrides, tier)) {
          tiers[tier] = settings.tierOverrides[tier] === true;
        }
      }
    }

    const forceSingle = preset.forceSingle || settings.clickMode === "allow_only";
    const effectiveSettings = {
      ...settings,
      tiers,
      reviewMode: preset.reviewMode,
      clickMode: forceSingle ? "allow_only" : "prefer_always",
      toolOverrides: preset.reviewMode ? {} : { ...settings.toolOverrides },
    };

    const active = settings.enabled && !preset.reviewMode;
    const shouldKeepalive = active && settings.backgroundKeepalive && preset.allowKeepalive;
    const shouldGroup = settings.autoTabGroup && watched && !preset.reviewMode;
    const shouldPreventDiscard = settings.preventTabDiscard && watched && !preset.reviewMode;

    return {
      cid: conv ? conv.cid : isValidConversationId(cid) ? cid : "",
      mode,
      isOverride,
      watched,
      reviewMode: preset.reviewMode,
      tiers,
      forceSingle,
      shouldKeepalive,
      shouldGroup,
      shouldPreventDiscard,
      effectiveSettings,
    };
  }

  function isTierEnabledForMode(settings, mode, tier) {
    const preset = Object.hasOwn(MODE_PRESETS, mode) ? MODE_PRESETS[mode] : MODE_PRESETS.auto;
    if (preset.reviewMode) return false;
    const normalized = toolsMod.normalizeSettings(settings);
    if (Object.hasOwn(normalized.tierOverrides, tier)) {
      return normalized.tierOverrides[tier] === true;
    }
    return Object.hasOwn(preset.tiers, tier) && Boolean(preset.tiers[tier]);
  }

  const exported = Object.freeze({
    CID_RE,
    CONV_MODES,
    MAX_CONVERSATIONS,
    MODE_PRESETS,
    isValidConversationId,
    extractConversationInfo,
    extractConversationId,
    sanitizeConversationTitle,
    normalizeConversationEntry,
    normalizeConversations,
    resolveEffectivePolicy,
    isTierEnabledForMode,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.WebAntigravityModes = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
