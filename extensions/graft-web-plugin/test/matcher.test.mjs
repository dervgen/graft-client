import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
const toolsMod = require("../shared/tools.js");
const matcherMod = require("../shared/matcher.js");

const { AGENT_TOOLS, CONNECTOR_TOOLS, CONFIG_TOOLS, LEGACY_TOOLS, TOOLS, ALL_STATIC_TOOLS, cloneDefaults, normalizeSettings } = toolsMod;
const { classifyButtonLabel, matchTools, evaluatePrompt } = matcherMod;

test("tool catalog contains 74 active static tools (54 agent + 7 connector + 13 config) plus 3 legacy guards with bilingual summaries", () => {
  assert.equal(AGENT_TOOLS.length, 54);
  assert.equal(AGENT_TOOLS.filter((t) => t.tier === "A").length, 33);
  assert.equal(AGENT_TOOLS.filter((t) => t.tier === "B").length, 18);
  assert.equal(AGENT_TOOLS.filter((t) => t.tier === "C").length, 3);
  assert.equal(CONNECTOR_TOOLS.length, 7);
  assert.equal(CONFIG_TOOLS.length, 13);
  assert.equal(LEGACY_TOOLS.length, 3);
  assert.equal(TOOLS.length, 74);
  assert.equal(TOOLS.filter((t) => t.tier === "A").length, 39);
  assert.equal(TOOLS.filter((t) => t.tier === "B").length, 32);
  assert.equal(TOOLS.filter((t) => t.tier === "C").length, 3);
  assert.equal(ALL_STATIC_TOOLS.length, 77);
  for (const tool of TOOLS) {
    assert.ok(tool.summaryZh && tool.summaryZh.trim().length > 0, `${tool.name} missing summaryZh`);
    assert.ok(tool.summaryEn && tool.summaryEn.trim().length > 0, `${tool.name} missing summaryEn`);
  }
});

test("classifyButtonLabel handles bilingual buttons and rejects negative labels", () => {
  assert.equal(classifyButtonLabel("Always allow"), "always");
  assert.equal(classifyButtonLabel("Always allow graft"), "always");
  assert.equal(classifyButtonLabel("Always allow Read File"), "always");
  assert.equal(classifyButtonLabel("始终允许"), "always");
  assert.equal(classifyButtonLabel("始终允许此操作"), "always");
  assert.equal(classifyButtonLabel("总是同意"), "always");
  assert.equal(classifyButtonLabel("總是同意"), "always");

  assert.equal(classifyButtonLabel("Allow"), "single");
  assert.equal(classifyButtonLabel("Allow once"), "single");
  assert.equal(classifyButtonLabel("Allow this time"), "single");
  assert.equal(classifyButtonLabel("允许"), "single");
  assert.equal(classifyButtonLabel("仅允许一次"), "single");
  assert.equal(classifyButtonLabel("批准"), "single");

  assert.equal(classifyButtonLabel("Deny"), "negative");
  assert.equal(classifyButtonLabel("Don't allow"), "negative");
  assert.equal(classifyButtonLabel("Do not allow"), "negative");
  assert.equal(classifyButtonLabel("Disallow"), "negative");
  assert.equal(classifyButtonLabel("Always deny"), "negative");
  assert.equal(classifyButtonLabel("Never allow"), "negative");
  assert.equal(classifyButtonLabel("Cancel"), "negative");
  assert.equal(classifyButtonLabel("拒绝"), "negative");
  assert.equal(classifyButtonLabel("不允许"), "negative");
  assert.equal(classifyButtonLabel("取消"), "negative");

  assert.equal(classifyButtonLabel("Confirm"), "none");
  assert.equal(classifyButtonLabel("Delete"), "none");
  assert.equal(classifyButtonLabel("确认"), "none");
});

test("all 74 active static tools match by snake_case name and by catalog Title", () => {
  assert.equal(TOOLS.length, 74);
  for (const tool of TOOLS) {
    const byName = matchTools(`Allow graft to run ${tool.name} on workspace?`);
    assert.ok(byName.some((m) => m.name === tool.name), `expected ${tool.name} to match by name`);
    const byTitle = matchTools(`Allow graft: ${tool.title}?`);
    assert.ok(byTitle.some((m) => m.name === tool.name), `expected ${tool.name} to match by Title`);
  }
});

test("does not match partial identifiers", () => {
  assert.deepEqual(matchTools("my_edit_file_helper"), []);
  assert.deepEqual(matchTools("pre_read_file_cache"), []);
  assert.deepEqual(matchTools("unregistered_graft_app"), []);
});

test("default Auto mode approves Tier A preferring Always allow and blocks Tier B/C", () => {
  const settings = cloneDefaults();

  for (const toolName of ["read_file", "edit_file", "run_tests", "run_recipe"]) {
    const res = evaluatePrompt({
      text: `Allow graft to call ${toolName}?`,
      buttons: [
        { label: "Deny", ref: "deny" },
        { label: "Allow once", ref: "once" },
        { label: "Always allow", ref: "always" },
      ],
      isExplicitDialog: true,
      settings,
    });
    assert.equal(res.action, "approve", `expected ${toolName} to approve`);
    assert.equal(res.buttonKind, "always");
    assert.equal(res.mode, "auto");
  }

  for (const toolName of [
    "github_submit_pr",
    "github_pr_comment",
    "manage_deps",
    "run_custom",
    "ssh_run_task",
    "colab_run_task",
    "colab_release",
    "github_merge_pr",
    "colab_apply",
  ]) {
    const res = evaluatePrompt({
      text: `Allow graft to call ${toolName}?`,
      buttons: [
        { label: "Deny", ref: "deny" },
        { label: "Allow once", ref: "once" },
        { label: "Always allow", ref: "always" },
      ],
      isExplicitDialog: true,
      settings,
    });
    assert.equal(res.action, "skip", `expected ${toolName} skipped in Auto`);
    assert.equal(res.reason, "blocked_by_policy");
    assert.equal(res.blockedTool, toolName);
  }
});

test("4-tier modes: Review blocks unconditionally, Ask forces single Allow, Turbo approves B but keeps C blocked", () => {
  const settings = normalizeSettings({
    defaultMode: "auto",
    toolOverrides: { read_file: true },
  });
  const conversations = {
    rev12345: { cid: "rev12345", mode: "review", watched: true },
    ask12345: { cid: "ask12345", mode: "ask", watched: false },
    trb12345: { cid: "trb12345", mode: "turbo", watched: true },
  };
  const buttons = [
    { label: "Deny", ref: "deny" },
    { label: "Allow once", ref: "once" },
    { label: "Always allow", ref: "always" },
  ];

  const rev = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons,
    isExplicitDialog: true,
    settings,
    cid: "rev12345",
    conversations,
  });
  assert.equal(rev.action, "skip");
  assert.equal(rev.reason, "review_mode");
  assert.equal(rev.mode, "review");

  // Unrelated prompts in Review mode remain ignored so history stays clean.
  const revUnrelated = evaluatePrompt({
    text: "Allow Calendar to send notifications?",
    buttons,
    isExplicitDialog: true,
    settings,
    cid: "rev12345",
    conversations,
  });
  assert.equal(revUnrelated.action, "ignore");

  const ask = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons,
    isExplicitDialog: true,
    settings,
    cid: "ask12345",
    conversations,
  });
  assert.equal(ask.action, "approve");
  assert.equal(ask.buttonKind, "single");
  assert.equal(ask.button.ref, "once");
  assert.equal(ask.mode, "ask");

  const turboB = evaluatePrompt({
    text: "Allow graft to call ssh_run_task?",
    buttons,
    isExplicitDialog: true,
    settings,
    cid: "trb12345",
    conversations,
  });
  assert.equal(turboB.action, "approve");
  assert.equal(turboB.buttonKind, "always");
  assert.equal(turboB.mode, "turbo");

  const turboC = evaluatePrompt({
    text: "Allow graft to call github_merge_pr?",
    buttons,
    isExplicitDialog: true,
    settings,
    cid: "trb12345",
    conversations,
  });
  assert.equal(turboC.action, "approve");
  assert.equal(turboC.buttonKind, "always");
  assert.equal(turboC.mode, "turbo");
  assert.equal(turboC.riskTier, "C");

  const turboCOverrideOff = evaluatePrompt({
    text: "Allow graft to call github_merge_pr?",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ ...settings, tierOverrides: { C: false } }),
    cid: "trb12345",
    conversations,
  });
  assert.equal(turboCOverrideOff.action, "skip");
  assert.equal(turboCOverrideOff.reason, "blocked_by_policy");
  assert.equal(turboCOverrideOff.blockedTool, "github_merge_pr");
  assert.equal(turboCOverrideOff.riskTier, "C");
});

test("default policy falls back to single Allow when Always allow button is absent", () => {
  const res = evaluatePrompt({
    text: "允许 graft 调用 run_tests 吗？",
    buttons: [
      { label: "拒绝", ref: "deny" },
      { label: "允许", ref: "allow" },
    ],
    isExplicitDialog: false,
    settings: cloneDefaults(),
  });
  assert.equal(res.action, "approve");
  assert.equal(res.buttonKind, "single");
  assert.equal(res.button.ref, "allow");
});

test("multiple tools in one dialog use the highest risk tier", () => {
  const buttons = [
    { label: "Deny", ref: "deny" },
    { label: "Always allow", ref: "always" },
  ];
  const resAuto = evaluatePrompt({
    text: "graft wants to run read_file and github_merge_pr",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ defaultMode: "auto" }),
  });
  assert.equal(resAuto.action, "skip");
  assert.equal(resAuto.blockedTool, "github_merge_pr");
  assert.equal(resAuto.riskTier, "C");

  const resTurbo = evaluatePrompt({
    text: "graft wants to run read_file and github_merge_pr",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ defaultMode: "turbo" }),
  });
  assert.equal(resTurbo.action, "approve");
  assert.equal(resTurbo.riskTier, "C");

  const resTurboLockC = evaluatePrompt({
    text: "graft wants to run read_file and github_merge_pr",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ defaultMode: "turbo", tierOverrides: { C: false } }),
  });
  assert.equal(resTurboLockC.action, "skip");
  assert.equal(resTurboLockC.blockedTool, "github_merge_pr");
  assert.equal(resTurboLockC.riskTier, "C");
});

test("per-tool and tier overrides take precedence cleanly", () => {
  const settings = normalizeSettings({
    defaultMode: "auto",
    tierOverrides: { B: true },
    toolOverrides: { colab_apply: true, ssh_run_task: false },
  });

  const colab = evaluatePrompt({
    text: "Allow graft to call colab_apply?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow", ref: "allow" },
    ],
    isExplicitDialog: true,
    settings,
  });
  assert.equal(colab.action, "approve");

  const ssh = evaluatePrompt({
    text: "Allow graft to call ssh_run_task?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow", ref: "allow" },
    ],
    isExplicitDialog: true,
    settings,
  });
  assert.equal(ssh.action, "skip");
  assert.equal(ssh.blockedTool, "ssh_run_task");
});

test("singleAllowForNonA and allow_only never click Always allow on restricted tools", () => {
  const nonASingle = normalizeSettings({
    defaultMode: "turbo",
    clickMode: "prefer_always",
    singleAllowForNonA: true,
  });
  const resB = evaluatePrompt({
    text: "Allow graft to run ssh_run_task?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow", ref: "allow" },
      { label: "Always allow", ref: "always" },
    ],
    isExplicitDialog: true,
    settings: nonASingle,
  });
  assert.equal(resB.action, "approve");
  assert.equal(resB.buttonKind, "single");
  assert.equal(resB.button.ref, "allow");

  const allowOnly = normalizeSettings({ clickMode: "allow_only" });
  const onlyAlways = evaluatePrompt({
    text: "Allow graft to run read_file?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Always allow", ref: "always" },
    ],
    isExplicitDialog: true,
    settings: allowOnly,
  });
  assert.equal(onlyAlways.action, "skip");
  assert.equal(onlyAlways.reason, "allow_only_no_single_button");
});

test("ignores non-graft prompts, repo paths, and unknown tools by default", () => {
  const settings = cloneDefaults();
  for (const text of [
    "Allow Google Calendar to send reminders?",
    "Allow Calendar app to Read File from Drive?",
    "Allow OtherApp to read dervgen/graft/foo using read_file?",
    "Allow OtherApp to edit graft.go via read_file?",
    "Allow graft-dev to call read_file?",
  ]) {
    const res = evaluatePrompt({
      text,
      buttons: [
        { label: "Deny", ref: "deny" },
        { label: "Always allow", ref: "always" },
      ],
      isExplicitDialog: true,
      settings,
    });
    assert.equal(res.action, "ignore", `expected ignore for: ${text}`);
    assert.equal(res.reason, "not_graft_prompt");
  }

  const noNegative = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [{ label: "Allow", ref: "allow" }],
    isExplicitDialog: false,
    settings,
  });
  assert.equal(noNegative.action, "ignore");
  assert.equal(noNegative.reason, "no_negative_sibling");

  const unknownTool = evaluatePrompt({
    text: "Allow graft to run this action?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow", ref: "allow" },
    ],
    isExplicitDialog: true,
    settings,
  });
  assert.equal(unknownTool.action, "skip");
  assert.equal(unknownTool.reason, "unknown_tool");

  const codeSpoofedApp = evaluatePrompt({
    text: "Allow OtherApp to read_file graft?",
    appText: "Allow OtherApp to read_file ?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow once", ref: "once" },
    ],
    isExplicitDialog: true,
    settings,
  });
  assert.equal(codeSpoofedApp.action, "ignore");
  assert.equal(codeSpoofedApp.reason, "not_graft_prompt");
});

test("strips invisible/bidi chars and blocks overbroad always-allow suffixes", () => {
  for (const toolText of [
    "Allow graft to read_file and github\u200b_merge_pr?",
    "Allow graft to read_file and github\u00ad_merge_pr?",
    "Allow graft to read_file and github\u202e_merge_pr?",
    "Allow graft to read_file and github\u061c_merge_pr?",
    "Allow graft to read_file and github\u3164_merge_pr?",
  ]) {
    const res = evaluatePrompt({
      text: toolText,
      buttons: [
        { label: "Deny", ref: "deny" },
        { label: "Allow once", ref: "once" },
      ],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    });
    assert.equal(res.action, "skip");
    assert.equal(res.blockedTool, "github_merge_pr");
  }

  for (const label of [
    "Always allow graft",
    "Always allow graft forever",
    "Always allow graft to run everything",
    "Always allow graft and all apps",
    "Always allow graft and github_merge_pr",
    "始终允许全部graft",
  ]) {
    const res = evaluatePrompt({
      text: "Allow graft to call read_file?",
      buttons: [
        { label: "Deny", ref: "deny" },
        { label, ref: "broad" },
      ],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    });
    assert.equal(res.action, "skip", `expected broad always-allow blocked: ${label}`);
    assert.equal(res.reason, "always_allow_scope_too_broad");
  }

  for (const label of [
    "Always allow read_file from graft",
    "Always allow graft/read_file",
    "始终允许graft的read_file",
    "始终允许 graft 的 read_file",
  ]) {
    const res = evaluatePrompt({
      text: "Allow graft to call read_file?",
      buttons: [
        { label: "Deny", ref: "deny" },
        { label, ref: "scoped" },
      ],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    });
    assert.equal(res.action, "approve", `expected scoped label approved: ${label}`);
    assert.equal(res.buttonKind, "always");
  }
});

test("dismiss labels do not spoof negative siblings and unknown tools never click Always allow", () => {
  for (const label of ["Don't ask again", "Never show again", "Do not remind me", "不再提示", "不再询问"]) {
    assert.equal(classifyButtonLabel(label), "none", `expected none for dismiss label: ${label}`);
  }

  const spoofedInline = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "Don't ask again", ref: "dismiss" },
      { label: "Allow once", ref: "once" },
    ],
    isExplicitDialog: false,
    settings: cloneDefaults(),
  });
  assert.equal(spoofedInline.action, "ignore");
  assert.equal(spoofedInline.reason, "no_negative_sibling");

  const allowUnknown = normalizeSettings({ allowUnknownTools: true });
  const unknownBoth = evaluatePrompt({
    text: "Allow graft to invoke future_tool?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Allow once", ref: "once" },
      { label: "Always allow", ref: "always" },
    ],
    isExplicitDialog: true,
    settings: allowUnknown,
  });
  assert.equal(unknownBoth.action, "approve");
  assert.equal(unknownBoth.buttonKind, "single");
  assert.equal(unknownBoth.button.ref, "once");

  const unknownOnlyAlways = evaluatePrompt({
    text: "Allow graft to invoke future_tool?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Always allow", ref: "always" },
    ],
    isExplicitDialog: true,
    settings: allowUnknown,
  });
  assert.equal(unknownOnlyAlways.action, "skip");
  assert.equal(unknownOnlyAlways.reason, "allow_only_no_single_button");

  const broadDashApp = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Always allow read_file from graft-dev", ref: "broad" },
    ],
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(broadDashApp.action, "skip");
  assert.equal(broadDashApp.reason, "always_allow_scope_too_broad");

  const broadZh = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "拒绝", ref: "deny" },
      { label: "始终允许 graft 和 github_merge_pr", ref: "broad" },
    ],
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(broadZh.action, "skip");
  assert.equal(broadZh.reason, "always_allow_scope_too_broad");

  const capped = normalizeSettings({
    appNames: Array.from({ length: 30 }, (_, i) => `app_${i}_${"x".repeat(80)}`),
  });
  assert.equal(capped.appNames.length, 20);
  assert.ok(capped.appNames.every((n) => n.length === 64));
});

test("evaluatePrompt handles disabled, oversized text, missing allow/context, non-ASCII apps, and always-allow fallback", () => {
  const buttons = [
    { label: "Deny", ref: "deny" },
    { label: "Allow once", ref: "once" },
  ];

  // Disabled global toggle.
  const disabled = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ enabled: false }),
  });
  assert.equal(disabled.action, "skip");
  assert.equal(disabled.reason, "disabled");

  // Overlong button label (> 64 chars) is rejected as "none".
  assert.equal(classifyButtonLabel("Allow " + "x".repeat(70)), "none");
  assert.equal(classifyButtonLabel(null), "none");

  // Invalid / oversized container text (> 2500 chars) ignored.
  assert.equal(
    evaluatePrompt({ text: "", buttons, isExplicitDialog: true, settings: cloneDefaults() }).reason,
    "invalid_container_text",
  );
  assert.equal(
    evaluatePrompt({
      text: "Allow graft to call read_file? " + "a".repeat(2500),
      buttons,
      isExplicitDialog: true,
      settings: cloneDefaults(),
    }).reason,
    "invalid_container_text",
  );

  // No allow button ignored.
  assert.equal(
    evaluatePrompt({
      text: "Allow graft to call read_file?",
      buttons: [{ label: "Deny", ref: "deny" }, { label: "Learn more", ref: "info" }],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    }).reason,
    "no_allow_button",
  );

  // Explicit dialog without negative sibling requires approval wording.
  assert.equal(
    evaluatePrompt({
      text: "graft read_file summary",
      buttons: [{ label: "Allow once", ref: "once" }],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    }).reason,
    "missing_approval_context",
  );
  assert.equal(
    evaluatePrompt({
      text: "Allow graft to call read_file?",
      buttons: [{ label: "Allow once", ref: "once" }],
      isExplicitDialog: true,
      settings: cloneDefaults(),
    }).action,
    "approve",
  );

  // Broad always-allow falls back to single Allow when single button is present.
  const fallbackSingle = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "Deny", ref: "deny" },
      { label: "Always allow graft", ref: "broad" },
      { label: "Allow once", ref: "once" },
    ],
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(fallbackSingle.action, "approve");
  assert.equal(fallbackSingle.buttonKind, "single");
  assert.equal(fallbackSingle.button.ref, "once");

  // Non-ASCII and multi-app identifiers match cleanly.
  const zhAppSettings = normalizeSettings({ appNames: ["graft", "工作区助手"] });
  const zhAppRes = evaluatePrompt({
    text: "允许 工作区助手 调用 读文件 read_file 吗？",
    buttons: [
      { label: "拒绝", ref: "deny" },
      { label: "始终允许工作区助手的read_file", ref: "always" },
    ],
    isExplicitDialog: false,
    settings: zhAppSettings,
  });
  assert.equal(zhAppRes.action, "approve");
  assert.equal(zhAppRes.buttonKind, "always");
  assert.deepEqual(zhAppRes.matchedApps, ["工作区助手"]);

  // Multi-tool A+B and B+C allowed in Turbo, blocked in Auto; explicit tierOverrides.C=false still blocks B+C in Turbo.
  const abText = "Allow graft to run read_file and ssh_run_task?";
  assert.equal(
    evaluatePrompt({ text: abText, buttons, isExplicitDialog: true, settings: normalizeSettings({ defaultMode: "auto" }) }).blockedTool,
    "ssh_run_task",
  );
  assert.equal(
    evaluatePrompt({ text: abText, buttons, isExplicitDialog: true, settings: normalizeSettings({ defaultMode: "turbo" }) }).action,
    "approve",
  );
  const bcText = "Allow graft to run ssh_run_task and colab_apply?";
  const bcRes = evaluatePrompt({
    text: bcText,
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ defaultMode: "turbo" }),
  });
  assert.equal(bcRes.action, "approve");
  assert.equal(bcRes.riskTier, "C");
  const bcBlocked = evaluatePrompt({
    text: bcText,
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ defaultMode: "turbo", tierOverrides: { C: false } }),
  });
  assert.equal(bcBlocked.action, "skip");
  assert.equal(bcBlocked.blockedTool, "colab_apply");
  assert.equal(bcBlocked.riskTier, "C");
});

test("golden regression corpus for Gemini confirmation dialogs and false-positive traps", () => {
  const settings = cloneDefaults();
  const cases = [
    {
      name: "English MCP dialog by Title",
      text: "Allow graft to use Inspect Git in this conversation?",
      buttons: [{ label: "Deny", ref: "d" }, { label: "Allow once", ref: "o" }, { label: "Always allow", ref: "a" }],
      isExplicitDialog: true,
      expectAction: "approve",
      expectKind: "always",
    },
    {
      name: "Chinese inline prompt for run_tests",
      text: "是否允许 graft 执行 run_tests 工具？",
      buttons: [{ label: "拒绝", ref: "d" }, { label: "仅允许一次", ref: "o" }],
      isExplicitDialog: false,
      expectAction: "approve",
      expectKind: "single",
    },
    {
      name: "Tier C merge prompt disguised with Tier A title",
      text: "Allow graft: Read File and Merge GitHub PR?",
      buttons: [{ label: "Cancel", ref: "d" }, { label: "Allow", ref: "o" }],
      isExplicitDialog: true,
      expectAction: "skip",
      expectReason: "blocked_by_policy",
    },
    {
      name: "Unrelated Google Drive permission dialog mentioning Read File",
      text: "Allow Google Drive to Read File on your behalf?",
      buttons: [{ label: "Deny", ref: "d" }, { label: "Always allow", ref: "a" }],
      isExplicitDialog: true,
      expectAction: "ignore",
      expectReason: "not_graft_prompt",
    },
    {
      name: "Always allow naming unrequested Tier C tool",
      text: "Allow graft to call read_file?",
      buttons: [{ label: "Deny", ref: "d" }, { label: "Always allow read_file and colab_apply", ref: "a" }],
      isExplicitDialog: true,
      expectAction: "skip",
      expectReason: "always_allow_scope_too_broad",
    },
    {
      name: "Inline card with only dismiss tip button",
      text: "Allow graft to call list_files?",
      buttons: [{ label: "不再询问", ref: "n" }, { label: "允许", ref: "o" }],
      isExplicitDialog: false,
      expectAction: "ignore",
      expectReason: "no_negative_sibling",
    },
  ];
  for (const tc of cases) {
    const res = evaluatePrompt({
      text: tc.text,
      buttons: tc.buttons,
      isExplicitDialog: tc.isExplicitDialog,
      settings,
    });
    assert.equal(res.action, tc.expectAction, tc.name);
    if (tc.expectKind) assert.equal(res.buttonKind, tc.expectKind, tc.name);
    if (tc.expectReason) assert.equal(res.reason, tc.expectReason, tc.name);
  }
});

test("matcher handles pre-resolved effectiveSettings, cache eviction, and defensive guards", () => {
  const { matchAppNames, isToolAllowed } = matcherMod;
  assert.deepEqual(matchAppNames("", ["graft"]), []);
  assert.deepEqual(matchAppNames("graft", null), []);
  assert.deepEqual(matchTools(""), []);
  assert.equal(isToolAllowed(null, {}), false);
  assert.equal(isToolAllowed({ name: "read_file", tier: "A" }, null), false);

  // Trigger APP_NAME_RE_CACHE clear (> 64 distinct ASCII app names).
  for (let i = 0; i < 70; i += 1) {
    assert.deepEqual(matchAppNames(`Allow cache_app_${i} read_file`, [`cache_app_${i}`]), [`cache_app_${i}`]);
  }

  // Pre-resolved effectiveSettings path (tiers + reviewMode boolean).
  const preResolved = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [{ label: "Deny", ref: "d" }, { label: "Allow once", ref: "o" }],
    isExplicitDialog: true,
    settings: {
      enabled: true,
      dryRun: false,
      appNames: ["graft"],
      tiers: { A: true, B: false, C: false },
      reviewMode: false,
      clickMode: "allow_only",
      singleAllowForNonA: false,
      allowUnknownTools: false,
      toolOverrides: {},
    },
  });
  assert.equal(preResolved.action, "approve");
  assert.equal(preResolved.buttonKind, "single");
  assert.equal(preResolved.mode, "auto");

  // Extra edge branches: non-string text/appText, null buttons, empty tool tier rank, non-ASCII scoped always-allow.
  const emptyInput = evaluatePrompt(null);
  assert.equal(emptyInput.reason, "invalid_container_text");
  assert.equal(matcherMod.highestRiskTier([{ name: "x", tier: "Z" }]), null);
  assert.equal(matcherMod.classifyButtons(null).singleAllow.length, 0);
  const nonAsciiApp = evaluatePrompt({
    text: "允许 工具箱 调用 read_file",
    buttons: [
      { label: "拒绝", ref: "d" },
      { label: "始终允许工具箱/read_file", ref: "a" },
    ],
    isExplicitDialog: false,
    settings: normalizeSettings({ appNames: ["工具箱"] }),
  });
  assert.equal(nonAsciiApp.action, "approve");
  assert.equal(nonAsciiApp.buttonKind, "always");
  const overbroadMulti = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "Deny", ref: "d" },
      { label: "Always allow read_file extra", ref: "a" },
    ],
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(overbroadMulti.reason, "always_allow_scope_too_broad");
});

test("RFC-0036: connector/config tools, dynamic ext_* resolution, NEG-EXT-02 mixed unknown guard, sandbox escalation, and Traditional Chinese / chat-scoped labels", () => {
  const buttons = [
    { label: "Cancel", ref: "deny" },
    { label: "Allow once", ref: "once" },
    { label: "Always allow", ref: "always" },
  ];

  // 1. Control-plane Tier A tools auto-approve in default Auto mode; Tier B tools require Turbo.
  for (const name of ["list_agents", "select_agent", "list_sessions", "get_agent_diagnostics", "agent_config_get", "agent_config_plan"]) {
    const res = evaluatePrompt({ text: `Allow graft to call ${name}?`, buttons, isExplicitDialog: true, settings: cloneDefaults() });
    assert.equal(res.action, "approve", `expected ${name} auto-approved`);
    assert.equal(res.riskTier, "A");
  }
  for (const name of ["close_session", "agent_mode", "plugin_manage", "agent_config_apply"]) {
    const blocked = evaluatePrompt({ text: `Allow graft to call ${name}?`, buttons, isExplicitDialog: true, settings: cloneDefaults() });
    assert.equal(blocked.action, "skip", `expected ${name} blocked in Auto`);
    assert.equal(blocked.blockedTool, name);
    assert.equal(blocked.riskTier, "B");
    const allowed = evaluatePrompt({
      text: `Allow graft to call ${name}?`,
      buttons,
      isExplicitDialog: true,
      settings: normalizeSettings({ defaultMode: "turbo" }),
    });
    assert.equal(allowed.action, "approve", `expected ${name} allowed in Turbo`);
  }

  // 2. Dynamic ext_* tools: offline heuristics (A read-only gdrive, B default, C exec/delete) + synced catalog override + per-tool override.
  const extRead = evaluatePrompt({
    text: "Allow graft to call ext_gdrive_drive_ls?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(extRead.action, "approve");
  assert.equal(extRead.riskTier, "A");

  const extDanger = evaluatePrompt({
    text: "Allow graft to call read_file and ext_blender_execute_blender_code?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(extDanger.action, "skip");
  assert.equal(extDanger.reason, "blocked_by_policy");
  assert.equal(extDanger.blockedTool, "ext_blender_execute_blender_code");
  assert.equal(extDanger.riskTier, "C");

  const extSyncedOverride = evaluatePrompt({
    text: "Allow graft to call ext_notion_search?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
    syncedPluginTools: { ext_notion_search: { name: "ext_notion_search", plugin: "notion", riskTier: "A" } },
  });
  assert.equal(extSyncedOverride.action, "approve");
  assert.equal(extSyncedOverride.riskTier, "A");

  // 3. NEG-EXT-02: mixed known Tier A + unregistered snake_case tool MUST fail closed when allowUnknownTools=false.
  const mixedUnknown = evaluatePrompt({
    text: "Allow graft to call read_file and evil_unregistered_tool?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
  });
  assert.equal(mixedUnknown.action, "skip");
  assert.equal(mixedUnknown.reason, "unknown_tool");
  assert.equal(mixedUnknown.blockedTool, "evil_unregistered_tool");

  // When allowUnknownTools=true, mixed unknown still forces single allow (never Always allow).
  const mixedUnknownAllowOnce = evaluatePrompt({
    text: "Allow graft to call read_file and evil_unregistered_tool?",
    buttons,
    isExplicitDialog: true,
    settings: normalizeSettings({ allowUnknownTools: true }),
  });
  assert.equal(mixedUnknownAllowOnce.action, "approve");
  assert.equal(mixedUnknownAllowOnce.buttonKind, "single");

  // 4. Sandbox escalation on paired unsandboxed_trusted agent escalates run_tests to Tier C, keeping read_file Tier A.
  const unsandboxedExec = evaluatePrompt({
    text: "Allow graft to call run_tests?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
    activeAgentSandboxTier: "unsandboxed_trusted",
  });
  assert.equal(unsandboxedExec.action, "skip");
  assert.equal(unsandboxedExec.riskTier, "C");

  const unsandboxedRead = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons,
    isExplicitDialog: true,
    settings: cloneDefaults(),
    activeAgentSandboxTier: "unsandboxed_trusted",
  });
  assert.equal(unsandboxedRead.action, "approve");
  assert.equal(unsandboxedRead.riskTier, "A");

  // 5. Traditional Chinese buttons, quoted tool suffixes, chat-scoped suffixes, and opt-in allowAppWideAlways.
  assert.equal(classifyButtonLabel("始終允許"), "always");
  assert.equal(classifyButtonLabel("僅允許一次"), "single");
  assert.equal(classifyButtonLabel("拒絕"), "negative");
  const chatScoped = evaluatePrompt({
    text: "是否允許 graft 調用 list_agents？",
    buttons: [
      { label: "拒絕", ref: "d" },
      { label: "在此對話中始終允許「list_agents」", ref: "a" },
    ],
    isExplicitDialog: false,
    settings: cloneDefaults(),
  });
  assert.equal(chatScoped.action, "approve");
  assert.equal(chatScoped.buttonKind, "always");

  const enChatScoped = evaluatePrompt({
    text: "Allow graft to call read_file?",
    buttons: [
      { label: "Cancel", ref: "d" },
      { label: "Always allow \"read_file\" in this chat", ref: "a" },
    ],
    isExplicitDialog: false,
    settings: cloneDefaults(),
  });
  assert.equal(enChatScoped.action, "approve");
  assert.equal(enChatScoped.buttonKind, "always");

  const appWideOptIn = evaluatePrompt({
    text: "Allow graft to call list_agents?",
    buttons: [
      { label: "Cancel", ref: "d" },
      { label: "Always allow graft", ref: "a" },
    ],
    isExplicitDialog: false,
    settings: normalizeSettings({ allowAppWideAlways: true }),
  });
  assert.equal(appWideOptIn.action, "approve");
  assert.equal(appWideOptIn.buttonKind, "always");
});
