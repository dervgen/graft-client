import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const toolsMod = require("../shared/tools.js");
const modesMod = require("../shared/modes.js");

const { cloneDefaults, normalizeSettings } = toolsMod;
const {
  MAX_CONVERSATIONS,
  isValidConversationId,
  extractConversationInfo,
  extractConversationId,
  sanitizeConversationTitle,
  normalizeConversations,
  resolveEffectivePolicy,
  isTierEnabledForMode,
} = modesMod;

test("extractConversationInfo handles standard URLs, multi-account URLs, bare IDs, and rejects foreign origins", () => {
  const std = extractConversationInfo("https://gemini.google.com/app/abc12345_xyz?hl=en");
  assert.deepEqual(std, {
    cid: "abc12345_xyz",
    accountPrefix: "",
    url: "https://gemini.google.com/app/abc12345_xyz",
  });

  const multi = extractConversationInfo("https://gemini.google.com/u/2/app/chat987654");
  assert.deepEqual(multi, {
    cid: "chat987654",
    accountPrefix: "/u/2",
    url: "https://gemini.google.com/u/2/app/chat987654",
  });

  assert.equal(extractConversationId("/u/1/app/rel_cid_99"), "rel_cid_99");
  assert.equal(extractConversationId("raw_cid_1234"), "raw_cid_1234");
  assert.equal(extractConversationInfo("https://evil.example.com/app/abc12345"), null);
  assert.equal(extractConversationInfo("//evil.com/app/abc12345"), null);
  assert.equal(extractConversationInfo("//gemini.google.com/app/abc12345"), null);
  assert.equal(extractConversationInfo("__proto__"), null);
  assert.equal(extractConversationInfo("constructor"), null);
  assert.equal(extractConversationInfo("prototype"), null);
  assert.equal(extractConversationInfo("https://gemini.google.com/app/__proto__"), null);
  assert.equal(extractConversationInfo("https://gemini.google.com/app/constructor"), null);
  assert.equal(extractConversationInfo("https://gemini.google.com/app/prototype"), null);
  assert.equal(isValidConversationId("__proto__"), false);
  assert.equal(isValidConversationId("constructor"), false);
  assert.equal(isValidConversationId("prototype"), false);
  assert.equal(extractConversationInfo("https://gemini.google.com/"), null);
  assert.equal(extractConversationInfo("ab"), null);
});

test("sanitizeConversationTitle strips Google Gemini suffix and ignores placeholders", () => {
  assert.equal(sanitizeConversationTitle("Refactor renderer - Google Gemini"), "Refactor renderer");
  assert.equal(sanitizeConversationTitle("Google Gemini"), "");
  assert.equal(sanitizeConversationTitle("Gemini"), "");
  assert.equal(sanitizeConversationTitle(""), "");
});

test("normalizeConversations preserves pinned/watched conversations ahead of eviction cap", () => {
  const raw = {};
  raw.pinned_one = {
    mode: "turbo",
    watched: true,
    title: "Keep me",
    updatedAt: "2020-01-01T00:00:00.000Z",
  };
  for (let i = 0; i < MAX_CONVERSATIONS + 20; i += 1) {
    raw[`conv_${String(i).padStart(4, "0")}`] = {
      mode: "inherit",
      watched: false,
      updatedAt: `2026-01-01T00:${String(i % 60).padStart(2, "0")}:00.000Z`,
    };
  }
  const normalized = normalizeConversations(raw);
  assert.equal(Object.keys(normalized).length, MAX_CONVERSATIONS);
  assert.ok(normalized.pinned_one, "watched/explicit-mode conversation must never be evicted");

  const withInvalidDate = {
    bad_date: { mode: "inherit", watched: false, updatedAt: "zzz-not-a-date" },
    ...Object.fromEntries(
      Array.from({ length: MAX_CONVERSATIONS }, (_, i) => [
        `real_${String(i).padStart(4, "0")}`,
        { mode: "inherit", watched: false, updatedAt: "2026-06-01T00:00:00.000Z" },
      ]),
    ),
  };
  const cleaned = normalizeConversations(withInvalidDate);
  assert.equal(Object.hasOwn(cleaned, "bad_date"), false, "invalid updatedAt must not outrank valid ISO timestamps");
});

test("resolveEffectivePolicy computes modes, keepalive, tab grouping, and C-tier safety", () => {
  const base = cloneDefaults();
  const convs = {
    c_review: { cid: "c_review", mode: "review", watched: true },
    c_ask: { cid: "c_ask", mode: "ask", watched: false },
    c_turbo: { cid: "c_turbo", mode: "turbo", watched: false },
    c_watch: { cid: "c_watch", mode: "inherit", watched: true },
  };

  const rev = resolveEffectivePolicy(base, "c_review", convs);
  assert.equal(rev.mode, "review");
  assert.equal(rev.reviewMode, true);
  assert.equal(rev.shouldKeepalive, false);
  assert.equal(rev.shouldGroup, false);
  assert.equal(rev.shouldPreventDiscard, false);
  assert.deepEqual(rev.tiers, { A: false, B: false, C: false });

  const ask = resolveEffectivePolicy(base, "c_ask", convs);
  assert.equal(ask.mode, "ask");
  assert.equal(ask.forceSingle, true);
  assert.equal(ask.shouldKeepalive, true);
  assert.equal(ask.shouldGroup, false);
  assert.deepEqual(ask.tiers, { A: true, B: false, C: false });

  const auto = resolveEffectivePolicy(base, "c_unknown", convs);
  assert.equal(auto.mode, "auto");
  assert.equal(auto.isOverride, false);
  assert.equal(auto.forceSingle, false);
  assert.equal(auto.shouldKeepalive, true);
  assert.equal(auto.shouldGroup, false);
  assert.equal(auto.shouldPreventDiscard, false);

  const watched = resolveEffectivePolicy(base, "c_watch", convs);
  assert.equal(watched.mode, "auto");
  assert.equal(watched.watched, true);
  assert.equal(watched.shouldGroup, true);
  assert.equal(watched.shouldPreventDiscard, true);

  const turbo = resolveEffectivePolicy(base, "c_turbo", convs);
  assert.equal(turbo.mode, "turbo");
  assert.equal(turbo.watched, true);
  assert.equal(turbo.shouldKeepalive, true);
  assert.equal(turbo.shouldGroup, true);
  assert.equal(turbo.shouldPreventDiscard, true);
  assert.deepEqual(turbo.tiers, { A: true, B: true, C: false });

  // Global keepalive toggle off disables keepalive even in Turbo.
  const noKeep = normalizeSettings({ backgroundKeepalive: false });
  assert.equal(resolveEffectivePolicy(noKeep, "c_turbo", convs).shouldKeepalive, false);

  // Disabled master toggle shuts down keepalive.
  const paused = normalizeSettings({ enabled: false });
  assert.equal(resolveEffectivePolicy(paused, "c_turbo", convs).shouldKeepalive, false);

  // Review stays off even with global tierOverrides.
  const unlocked = normalizeSettings({ tierOverrides: { A: true, B: true, C: true } });
  assert.equal(isTierEnabledForMode(unlocked, "review", "A"), false);
  assert.equal(isTierEnabledForMode(unlocked, "turbo", "C"), true);

  // Prototype keys must never be treated as valid modes, tiers, or conversations.
  const protoResolved = resolveEffectivePolicy(base, "toString", {});
  assert.equal(protoResolved.isOverride, false);
  assert.equal(protoResolved.mode, "auto");
  assert.equal(isTierEnabledForMode(base, "toString", "A"), true);
  assert.equal(isTierEnabledForMode(base, "auto", "toString"), false);
  const cleanedProto = normalizeConversations({
    constructor: { mode: "turbo", watched: true },
    prototype: { mode: "turbo", watched: true },
    valid_conv_1: { mode: "ask", watched: false },
  });
  assert.equal(Object.hasOwn(cleanedProto, "constructor"), false);
  assert.equal(Object.hasOwn(cleanedProto, "prototype"), false);
  assert.equal(Object.hasOwn(cleanedProto, "valid_conv_1"), true);
});
