import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const toolsMod = require("../shared/tools.js");
const modesMod = require("../shared/modes.js");

const { cloneDefaults, normalizeSettings, normalizeStats } = toolsMod;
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
  assert.deepEqual(turbo.tiers, { A: true, B: true, C: true });

  // Global keepalive toggle off disables keepalive even in Turbo.
  const noKeep = normalizeSettings({ backgroundKeepalive: false });
  assert.equal(resolveEffectivePolicy(noKeep, "c_turbo", convs).shouldKeepalive, false);

  // Disabled master toggle shuts down keepalive.
  const paused = normalizeSettings({ enabled: false });
  assert.equal(resolveEffectivePolicy(paused, "c_turbo", convs).shouldKeepalive, false);

  // Review stays off even with global tierOverrides; Turbo Tier C can still be explicitly disabled.
  const unlocked = normalizeSettings({ tierOverrides: { A: true, B: true, C: true } });
  assert.equal(isTierEnabledForMode(unlocked, "review", "A"), false);
  assert.equal(isTierEnabledForMode(unlocked, "turbo", "C"), true);
  const lockC = normalizeSettings({ tierOverrides: { C: false } });
  assert.equal(isTierEnabledForMode(lockC, "turbo", "C"), false);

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

test("normalizeStats clamps invalid numbers and fills missing keys safely", () => {
  assert.deepEqual(normalizeStats(null), {
    approved: 0,
    alwaysAllowed: 0,
    singleAllowed: 0,
    skipped: 0,
    dryRunHits: 0,
  });
  assert.deepEqual(
    normalizeStats({
      approved: 12.9,
      alwaysAllowed: -3,
      singleAllowed: Number.NaN,
      skipped: Number.POSITIVE_INFINITY,
      dryRunHits: "5",
      extraKey: 999,
    }),
    {
      approved: 12,
      alwaysAllowed: 0,
      singleAllowed: 0,
      skipped: 0,
      dryRunHits: 0,
    },
  );
});

test("normalizeSettings and extractConversationInfo handle malformed inputs and multi-account entries", () => {
  const def = normalizeSettings(null);
  assert.equal(def.defaultMode, "auto");
  assert.deepEqual(def.appNames, ["graft"]);

  const clamped = normalizeSettings({
    enabled: "yes",
    dryRun: 1,
    language: "fr",
    defaultMode: "godmode",
    clickMode: "invalid",
    clickDelayMs: 99999,
    appNames: ["", "  ", "graft", "graft", "custom-app"],
    tabGroupTitle: "   " + "T".repeat(60),
    tierOverrides: { A: true, B: "yes", Z: true },
    toolOverrides: { read_file: false, nonexistent_tool: true, edit_file: "true" },
  });
  assert.equal(clamped.enabled, true);
  assert.equal(clamped.dryRun, false);
  assert.equal(clamped.language, "auto");
  assert.equal(clamped.defaultMode, "auto");
  assert.equal(clamped.clickMode, "prefer_always");
  assert.equal(clamped.clickDelayMs, 2000);
  assert.deepEqual(clamped.appNames, ["graft", "custom-app"]);
  assert.equal(clamped.tabGroupTitle.length, 40);
  assert.deepEqual(clamped.tierOverrides, { A: true });
  assert.deepEqual(clamped.toolOverrides, { read_file: false });

  assert.equal(extractConversationInfo(null), null);
  assert.equal(extractConversationInfo("   "), null);
  assert.equal(extractConversationInfo("/u/abc/app/badpath"), null);
  assert.equal(extractConversationInfo("not a valid url with spaces"), null);
  assert.equal(extractConversationInfo("https://gemini.google.com/u/3/app/__proto__"), null);
  assert.equal(extractConversationInfo("/\\evil.example.com/app/abc12345"), null);

  const normalized = normalizeConversations({
    chat_acc: { mode: "ask", accountPrefix: "/u/4", url: "https://evil.example.com/app/chat_acc" },
    chat_bad_prefix: { mode: "invalid", accountPrefix: "/u/nope" },
    bad_cid: null,
  });
  assert.equal(normalized.chat_acc.url, "https://gemini.google.com/u/4/app/chat_acc");
  assert.equal(normalized.chat_bad_prefix.mode, "inherit");
  assert.equal(normalized.chat_bad_prefix.accountPrefix, "");
  assert.equal(Object.hasOwn(normalized, "chat_bad_prefix"), true);
  assert.equal(sanitizeConversationTitle(null), "");
  assert.deepEqual(normalizeConversations(null), {});
});

test("RFC-0036: extractGeminiTabContext handles draft /app, Gem /gem/<id>[/<cid>], draft preset policy, and policy bundle import/export", () => {
  const { extractGeminiTabContext } = modesMod;
  const { exportPolicyBundle, importPolicyBundle } = toolsMod;

  assert.deepEqual(extractGeminiTabContext("https://gemini.google.com/app"), {
    kind: "draft",
    cid: "",
    accountPrefix: "",
    gemId: "",
    isDraft: true,
    url: "https://gemini.google.com/app",
  });
  assert.deepEqual(extractGeminiTabContext("https://gemini.google.com/u/2/app/"), {
    kind: "draft",
    cid: "",
    accountPrefix: "/u/2",
    gemId: "",
    isDraft: true,
    url: "https://gemini.google.com/u/2/app",
  });
  assert.deepEqual(extractGeminiTabContext("https://gemini.google.com/gem/graft-dev"), {
    kind: "gem_draft",
    cid: "",
    accountPrefix: "",
    gemId: "graft-dev",
    isDraft: true,
    url: "https://gemini.google.com/gem/graft-dev",
  });
  const gemChat = extractGeminiTabContext("https://gemini.google.com/u/1/gem/graft-dev/chat_gem_01");
  assert.deepEqual(gemChat, {
    kind: "gem_chat",
    cid: "chat_gem_01",
    accountPrefix: "/u/1",
    gemId: "graft-dev",
    isDraft: false,
    url: "https://gemini.google.com/u/1/gem/graft-dev/chat_gem_01",
  });

  const normGem = normalizeConversations({
    chat_gem_01: { mode: "turbo", watched: true, url: gemChat.url },
  });
  assert.equal(normGem.chat_gem_01.gemId, "graft-dev");
  assert.equal(normGem.chat_gem_01.url, "https://gemini.google.com/u/1/gem/graft-dev/chat_gem_01");

  const draftRev = resolveEffectivePolicy(cloneDefaults(), "", {}, { isDraft: true, draftMode: "review" });
  assert.equal(draftRev.mode, "review");
  assert.equal(draftRev.reviewMode, true);
  assert.equal(draftRev.shouldKeepalive, false);

  const bundle = exportPolicyBundle({
    defaultMode: "turbo",
    allowAppWideAlways: true,
    toolOverrides: { ext_gdrive_drive_ls: true, github_merge_pr: false },
  });
  assert.equal(bundle.schemaVersion, 2);
  assert.equal("consoleAuth" in bundle, false);
  const imported = importPolicyBundle(JSON.stringify(bundle));
  assert.equal(imported.defaultMode, "turbo");
  assert.equal(imported.allowAppWideAlways, true);
  assert.equal(imported.toolOverrides.ext_gdrive_drive_ls, true);
  assert.equal(imported.toolOverrides.github_merge_pr, false);
  assert.throws(() => importPolicyBundle("{}"), /invalid_policy_bundle/);
});
