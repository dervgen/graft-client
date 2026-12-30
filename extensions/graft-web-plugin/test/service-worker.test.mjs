import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function readExt(rel) {
  return fs.readFileSync(path.join(extDir, rel), "utf8");
}

function createSWHarness(initial = {}) {
  const storageData = structuredClone({
    settings: initial.settings,
    conversations: initial.conversations || {},
    stats: initial.stats || { approved: 0, alwaysAllowed: 0, singleAllowed: 0, skipped: 0, dryRunHits: 0 },
    logs: initial.logs || [],
    lastDiagnostic: initial.lastDiagnostic || null,
  });
  if (initial.settings === undefined) delete storageData.settings;

  const tabs = structuredClone(initial.tabs || []);
  const groups = structuredClone(initial.groups || []);
  const badges = [];
  const alarms = new Map();
  const alarmListeners = [];
  const storageListeners = [];
  const installedListeners = [];
  const startupListeners = [];
  const tabUpdatedListeners = [];
  const tabRemovedListeners = [];
  const tabMessages = [];
  const createdTabs = [];
  const updatedTabs = [];
  const updatedWindows = [];
  const portConnectListeners = [];
  const fetchCalls = [];
  const removedPermissions = [];
  const fetchHandler = initial.fetchHandler || (async (url, init) => {
    fetchCalls.push({ url, init });
    return { ok: true, status: 200, text: async () => "{}" };
  });
  let failNextSet = initial.failNextSet === true;
  let onMessageFn = null;
  let nextGroupId = 100;
  let panelBehavior = null;

  const chrome = {
    runtime: {
      id: "ext-test-id",
      getManifest: () => ({ version: "0.2.0" }),
      onInstalled: { addListener: (fn) => installedListeners.push(fn) },
      onStartup: { addListener: (fn) => startupListeners.push(fn) },
      onConnect: { addListener: (fn) => portConnectListeners.push(fn) },
      onMessage: { addListener: (fn) => { onMessageFn = fn; } },
    },
    permissions: {
      remove: async (req) => {
        removedPermissions.push(req);
        return true;
      },
    },
    action: {
      setBadgeText: async ({ text }) => badges.push({ text }),
      setBadgeBackgroundColor: async ({ color }) => {
        if (badges.length > 0) badges[badges.length - 1].color = color;
      },
    },
    sidePanel: {
      setPanelBehavior: async (cfg) => { panelBehavior = cfg; },
    },
    alarms: {
      get: async (name) => alarms.get(name) || null,
      create: async (name, info) => alarms.set(name, info),
      clear: async (name) => alarms.delete(name),
      onAlarm: { addListener: (fn) => alarmListeners.push(fn) },
    },
    storage: {
      local: {
        get: async (keys) => {
          const arr = Array.isArray(keys) ? keys : keys ? [keys] : Object.keys(storageData);
          const out = {};
          for (const k of arr) if (k in storageData) out[k] = structuredClone(storageData[k]);
          return out;
        },
        set: async (updates) => {
          if (failNextSet) {
            failNextSet = false;
            throw new Error("storage quota error");
          }
          const changes = {};
          for (const [k, v] of Object.entries(updates)) {
            changes[k] = { oldValue: structuredClone(storageData[k]), newValue: structuredClone(v) };
            storageData[k] = structuredClone(v);
          }
          for (const fn of storageListeners) fn(changes, "local");
        },
      },
      onChanged: { addListener: (fn) => storageListeners.push(fn) },
    },
    tabGroups: {
      query: async ({ windowId, title }) => groups.filter((g) => g.windowId === windowId && g.title === title),
      update: async (id, props) => {
        const g = groups.find((x) => x.id === id);
        if (g) Object.assign(g, props);
      },
    },
    windows: {
      update: async (windowId, props) => updatedWindows.push({ windowId, props }),
    },
    tabs: {
      query: async (q) => {
        if (q && Array.isArray(q.url) && q.url.includes("https://gemini.google.com/*")) {
          return tabs.filter((t) => typeof t.url === "string" && t.url.startsWith("https://gemini.google.com/")).map((t) => ({ ...t }));
        }
        return tabs.map((t) => ({ ...t }));
      },
      get: async (id) => tabs.find((t) => t.id === id),
      create: async (opts) => {
        const created = { id: 900 + createdTabs.length, windowId: 10, groupId: -1, autoDiscardable: true, ...opts };
        tabs.push(created);
        createdTabs.push(created);
        return created;
      },
      update: async (id, props) => {
        updatedTabs.push({ id, props });
        const t = tabs.find((x) => x.id === id);
        if (t) Object.assign(t, props);
      },
      group: async ({ groupId, tabIds, createProperties }) => {
        let gid = groupId;
        if (gid === undefined) {
          gid = nextGroupId++;
          groups.push({ id: gid, windowId: createProperties.windowId, title: "" });
        }
        for (const tid of tabIds) {
          const t = tabs.find((x) => x.id === tid);
          if (t) t.groupId = gid;
        }
        return gid;
      },
      ungroup: async (tid) => {
        const t = tabs.find((x) => x.id === tid);
        if (t) t.groupId = -1;
      },
      sendMessage: async (tabId, msg) => {
        tabMessages.push({ tabId, msg });
        if (initial.throwOnTabMessage) throw new Error("unattached tab");
        return { ok: true };
      },
      onUpdated: { addListener: (fn) => tabUpdatedListeners.push(fn) },
      onRemoved: { addListener: (fn) => tabRemovedListeners.push(fn) },
    },
  };

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    chrome,
    fetch: (url, init) => {
      fetchCalls.push({ url, init });
      return fetchHandler(url, init);
    },
    AbortController,
    TextDecoder,
    setTimeout,
    clearTimeout,
    URL,
    Date,
    Set,
    Map,
    Promise,
    JSON,
    Object,
    Array,
    Number,
    String,
    Boolean,
    importScripts: (...paths) => {
      for (const p of paths) {
        const rel = p.startsWith("./") ? `background/${p.slice(2)}` : p.replace(/^\.\.\//, "");
        vm.runInContext(readExt(rel), ctx, { filename: rel });
      }
    },
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(readExt("background/service-worker.js"), ctx, { filename: "background/service-worker.js" });

  const invoke = (msg, sender = { id: "ext-test-id" }) =>
    new Promise((resolve) => {
      let replied = false;
      const ret = onMessageFn(msg, sender, (res) => {
        replied = true;
        resolve(res);
      });
      if (ret === false && !replied) resolve(undefined);
    });

  return {
    storageData,
    tabs,
    groups,
    badges,
    alarms,
    tabMessages,
    createdTabs,
    updatedTabs,
    updatedWindows,
    fetchCalls,
    removedPermissions,
    connectConsolePort: () => {
      const disconnectFns = [];
      const messages = [];
      const port = {
        name: "graft-sidepanel-console",
        sender: { id: "ext-test-id", url: "chrome-extension://ext-test-id/sidepanel/panel.html" },
        postMessage: (m) => messages.push(m),
        onDisconnect: { addListener: (fn) => disconnectFns.push(fn) },
        disconnect: () => {
          for (const fn of disconnectFns) fn();
        },
        messages,
      };
      for (const fn of portConnectListeners) fn(port);
      return port;
    },
    getPanelBehavior: () => panelBehavior,
    setFailNextSet: (v) => { failNextSet = v; },
    fireInstalled: async () => {
      for (const fn of installedListeners) fn({ reason: "install" });
      await new Promise((r) => setImmediate(r));
    },
    fireStartup: async () => {
      for (const fn of startupListeners) fn();
      await new Promise((r) => setImmediate(r));
    },
    fireAlarm: async (name) => {
      for (const fn of alarmListeners) fn({ name });
      await new Promise((r) => setImmediate(r));
    },
    fireTabUpdated: async (tabId, changeInfo, tab) => {
      for (const fn of tabUpdatedListeners) fn(tabId, changeInfo, tab);
      await new Promise((r) => setImmediate(r));
    },
    fireTabRemoved: async (tabId) => {
      for (const fn of tabRemovedListeners) fn(tabId);
      await new Promise((r) => setImmediate(r));
    },
    invoke,
  };
}

test("service-worker enforces sender ACL and initializes defaults + Side Panel behavior idempotently", async () => {
  const sw = createSWHarness();
  await sw.fireInstalled();
  assert.deepEqual({ ...sw.getPanelBehavior() }, { openPanelOnActionClick: true });
  assert.equal(sw.storageData.settings.defaultMode, "auto");
  assert.equal(sw.storageData.settings.enabled, true);

  // Foreign sender ignored.
  assert.equal(await sw.invoke({ type: "CLEAR_HISTORY" }, { id: "evil" }), undefined);

  // Content script tab sender blocked from privileged actions.
  const tabSender = { id: "ext-test-id", tab: { id: 1 } };
  for (const type of ["SET_CONVERSATION_MODE", "REMOVE_CONVERSATION", "FOCUS_OR_OPEN_CONVERSATION", "GROUP_TAB_NOW", "CLEAR_HISTORY", "SYNC_PROTECTION_NOW"]) {
    const res = await sw.invoke({ type, cid: "conv_1234" }, tabSender);
    assert.deepEqual({ ...res }, { ok: false, error: "forbidden_sender" }, type);
  }
  // Content script allowed messages pass ACL.
  assert.equal((await sw.invoke({ type: "SYNC_TAB_META", url: "https://gemini.google.com/app/conv_ok", title: "Ok" }, tabSender)).ok, true);
  // Content script with Gemini sender.url stays blocked from privileged actions.
  assert.deepEqual(
    { ...(await sw.invoke({ type: "CLEAR_HISTORY" }, { id: "ext-test-id", tab: { id: 1 }, url: "https://gemini.google.com/app/conv_ok" })) },
    { ok: false, error: "forbidden_sender" },
  );
  // Extension's own HTML page opened in a tab IS allowed.
  assert.equal(
    (await sw.invoke({ type: "CLEAR_HISTORY" }, { id: "ext-test-id", tab: { id: 2 }, url: "chrome-extension://ext-test-id/sidepanel/panel.html" })).ok,
    true,
  );
});

test("service-worker drives badge state machine across OFF, DRY, 0, count, and 999+", async () => {
  const sw = createSWHarness({
    settings: { enabled: false, dryRun: false },
    stats: { approved: 0, alwaysAllowed: 0, singleAllowed: 0, skipped: 0, dryRunHits: 0 },
  });
  await sw.fireStartup();
  assert.deepEqual(sw.badges.at(-1), { text: "OFF", color: "#64748b" });

  await sw.storageData;
  sw.storageData.settings.enabled = true;
  sw.storageData.settings.dryRun = true;
  await sw.fireStartup();
  assert.deepEqual(sw.badges.at(-1), { text: "DRY", color: "#d97706" });

  sw.storageData.settings.dryRun = false;
  sw.storageData.stats.approved = 0;
  await sw.fireStartup();
  assert.deepEqual(sw.badges.at(-1), { text: "", color: "#0f766e" });

  sw.storageData.stats.approved = 42;
  await sw.fireStartup();
  assert.deepEqual(sw.badges.at(-1), { text: "42", color: "#0f766e" });

  sw.storageData.stats.approved = 1500;
  await sw.fireStartup();
  assert.deepEqual(sw.badges.at(-1), { text: "999+", color: "#0f766e" });
});

test("service-worker manages keepalive alarm lifecycle and swallows unattached tab wakeup errors", async () => {
  const sw = createSWHarness({
    settings: { enabled: true, backgroundKeepalive: true },
    tabs: [{ id: 7, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/chat_keep" }],
    throwOnTabMessage: true,
  });
  await sw.invoke({ type: "SYNC_PROTECTION_NOW" });
  assert.deepEqual({ ...sw.alarms.get("web-antigravity-keepalive") }, { periodInMinutes: 0.5 });

  await sw.fireAlarm("web-antigravity-keepalive");
  assert.equal(sw.tabMessages.length, 1);
  assert.equal(sw.tabMessages[0].msg.type, "KEEPALIVE_WAKEUP");

  // Switching tab conversation to Review clears alarm when no other active Gemini tabs remain.
  await sw.invoke({
    type: "SET_CONVERSATION_MODE",
    cid: "chat_keep",
    url: "https://gemini.google.com/app/chat_keep",
    mode: "review",
  });
  assert.equal(sw.alarms.has("web-antigravity-keepalive"), false);

  await sw.fireAlarm("web-antigravity-keepalive");
  assert.equal(sw.tabMessages.length, 1);
});

test("service-worker handles conversation CRUD, origin checks, log/diagnostic sanitization, and storage queue recovery", async () => {
  const sw = createSWHarness({
    settings: { enabled: true, autoTabGroup: true, tabGroupTitle: "Web Antigravity" },
    tabs: [
      { id: 1, windowId: 5, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/conv_open" },
      { id: 2, windowId: 5, groupId: -1, autoDiscardable: true, url: "https://example.com/" },
    ],
  });

  // Turbo auto-sets watched: true.
  const setRes = await sw.invoke({
    type: "SET_CONVERSATION_MODE",
    cid: "conv_turbo",
    url: "https://gemini.google.com/u/1/app/conv_turbo",
    mode: "turbo",
  });
  assert.equal(setRes.ok, true);
  assert.equal(setRes.entry.watched, true);
  assert.equal(setRes.entry.accountPrefix, "/u/1");

  // Focus reuses existing tab; open creates new tab for unknown cid.
  const reused = await sw.invoke({ type: "FOCUS_OR_OPEN_CONVERSATION", cid: "conv_open" });
  assert.equal(reused.reused, true);
  assert.equal(reused.tabId, 1);
  assert.equal(sw.updatedWindows.at(-1).windowId, 5);

  const opened = await sw.invoke({ type: "FOCUS_OR_OPEN_CONVERSATION", cid: "conv_turbo" });
  assert.equal(opened.reused, false);
  assert.equal(sw.createdTabs.length, 1);

  // GROUP_TAB_NOW rejects non-Gemini origin and invalid tab ID.
  assert.equal((await sw.invoke({ type: "GROUP_TAB_NOW", tabId: 2 })).error, "unsupported_tab_origin");
  assert.equal((await sw.invoke({ type: "GROUP_TAB_NOW", tabId: "bad" })).error, "invalid_tab_id");

  // syncTabMeta is a no-op when metadata is unchanged.
  await sw.invoke({ type: "SYNC_TAB_META", url: "https://gemini.google.com/app/conv_meta", title: "Meta" });
  const prevUpdatedAt = sw.storageData.conversations.conv_meta.updatedAt;
  await sw.invoke({ type: "SYNC_TAB_META", url: "https://gemini.google.com/app/conv_meta", title: "Meta" });
  assert.equal(sw.storageData.conversations.conv_meta.updatedAt, prevUpdatedAt);

  // Sanitization clamps/drops bad log & diagnostic fields.
  await sw.invoke({
    type: "RECORD_OUTCOME",
    logEntry: {
      action: "skip",
      cid: "__proto__",
      mode: "bogus",
      buttonKind: "invalid",
      riskTier: "Z",
      tools: Array.from({ length: 40 }, () => "x".repeat(80)),
      reason: "r".repeat(90),
      blockedTool: "b".repeat(90),
    },
    diagnostic: {
      action: "skip",
      textLength: 99999999,
      buttonLabels: Array.from({ length: 20 }, () => "l".repeat(120)),
      blockedTool: "github_merge_pr",
    },
  });
  const savedLog = sw.storageData.logs[0];
  assert.equal(savedLog.cid, "");
  assert.equal(savedLog.mode, "");
  assert.equal(savedLog.buttonKind, null);
  assert.equal(savedLog.riskTier, null);
  assert.equal(savedLog.tools.length, 30);
  assert.equal(savedLog.tools[0].length, 64);
  assert.equal(savedLog.reason.length, 64);
  assert.equal(savedLog.blockedTool.length, 64);
  assert.equal(sw.storageData.lastDiagnostic.textLength, 100000);
  assert.equal(sw.storageData.lastDiagnostic.buttonLabels.length, 12);
  assert.equal(sw.storageData.lastDiagnostic.blockedTool, "github_merge_pr");

  // Failed storage write must not wedge storageQueue.
  sw.setFailNextSet(true);
  const failed = await sw.invoke({ type: "CLEAR_HISTORY" });
  assert.equal(failed.ok, false);
  const cleared = await sw.invoke({ type: "CLEAR_HISTORY" });
  assert.equal(cleared.ok, true);
  assert.equal(sw.storageData.logs.length, 0);
  assert.equal(sw.storageData.lastDiagnostic, null);
  assert.equal(sw.storageData.stats.skipped, 0);
});

test("service-worker truncates oversized legacy logs on install and self-clears alarm via tab lifecycle events", async () => {
  const sw = createSWHarness({
    settings: { enabled: true, backgroundKeepalive: true },
    logs: [
      { action: "bogus_legacy" },
      null,
      ...Array.from({ length: 240 }, (_, i) => ({ action: "approve", ts: "2026-12-21T00:00:00Z", idx: i })),
    ],
    tabs: [{ id: 11, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/tab_life" }],
  });
  await sw.fireInstalled();
  assert.equal(sw.storageData.logs.length, 200);
  assert.equal(sw.storageData.logs.every((l) => l.action === "approve"), true);
  assert.equal(sw.alarms.has("web-antigravity-keepalive"), true);

  // Removing the last Gemini tab triggers syncProtectionAndAlarm and clears alarm.
  sw.tabs.length = 0;
  await sw.fireTabRemoved(11);
  assert.equal(sw.alarms.has("web-antigravity-keepalive"), false);

  // Navigating a tab into Gemini re-creates the alarm via tabs.onUpdated.
  const newTab = { id: 12, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/tab_new" };
  sw.tabs.push(newTab);
  await sw.fireTabUpdated(12, { status: "complete" }, newTab);
  assert.equal(sw.alarms.has("web-antigravity-keepalive"), true);

  // Alarm tick with 0 matching keepalive tabs self-clears cleanly while enabled stays true.
  sw.tabs.length = 0;
  await sw.fireAlarm("web-antigravity-keepalive");
  assert.equal(sw.alarms.has("web-antigravity-keepalive"), false);
});

test("service-worker auto-ungroups extension-grouped tabs on SPA switch or leaving Gemini while preserving manual groups", async () => {
  const sw = createSWHarness({
    settings: { enabled: true, autoTabGroup: true, tabGroupTitle: "Web Antigravity", preventTabDiscard: true },
    conversations: {
      conv_turbo_a: { cid: "conv_turbo_a", mode: "turbo", watched: true, url: "https://gemini.google.com/app/conv_turbo_a" },
    },
    tabs: [
      { id: 21, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/conv_turbo_a" },
      { id: 22, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/conv_manual" },
    ],
  });

  // 1. Auto-group turbo tab 21.
  await sw.invoke({ type: "SYNC_PROTECTION_NOW" });
  const managedGroupId = sw.tabs[0].groupId;
  assert.notEqual(managedGroupId, -1);
  assert.equal(sw.tabs[0].autoDiscardable, false);

  // 2. Manually group non-turbo tab 22; subsequent sync must NOT yank tab 22 out.
  await sw.invoke({ type: "GROUP_TAB_NOW", tabId: 22 });
  assert.equal(sw.tabs[1].groupId, managedGroupId);
  await sw.invoke({ type: "SYNC_PROTECTION_NOW" });
  assert.equal(sw.tabs[1].groupId, managedGroupId, "manually grouped tab must stay grouped");

  // 3. SPA-switch tab 21 from turbo to an unwatched conversation -> ungroups tab 21 and restores autoDiscardable.
  sw.tabs[0].url = "https://gemini.google.com/app/conv_plain_b";
  await sw.fireTabUpdated(21, { url: sw.tabs[0].url }, sw.tabs[0]);
  assert.equal(sw.tabs[0].groupId, -1, "auto-grouped tab must ungroup when switched to unwatched chat");
  assert.equal(sw.tabs[0].autoDiscardable, true);
  assert.equal(sw.tabs[1].groupId, managedGroupId);

  // 4. Switch tab 21 back to turbo (re-auto-grouped), then simulate navigating away from Gemini.
  sw.tabs[0].url = "https://gemini.google.com/app/conv_turbo_a";
  await sw.fireTabUpdated(21, { url: sw.tabs[0].url }, sw.tabs[0]);
  assert.equal(sw.tabs[0].groupId, managedGroupId);
  sw.tabs[0].url = "https://example.com/";
  await sw.fireTabUpdated(21, { status: "complete" }, { id: 21, windowId: 1 });
  assert.equal(sw.tabs[0].groupId, -1, "auto-grouped tab must ungroup after navigating away from Gemini");
  assert.equal(sw.tabs[0].autoDiscardable, true, "autoDiscardable must restore after navigating away from Gemini");
  assert.equal(sw.tabs[1].groupId, managedGroupId);
});

test("RFC-0036 NEG-EXT-06: zero network calls when unpaired, opt-in Console pairing/SSE/abort/kill/approve, and draft tab promotion", async () => {
  // 1. Unpaired lifecycle makes ZERO fetch calls.
  const unpaired = createSWHarness({
    tabs: [{ id: 1, windowId: 1, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app" }],
  });
  await unpaired.fireInstalled();
  await unpaired.fireStartup();
  await unpaired.invoke({ type: "SYNC_PROTECTION_NOW" });
  const unpairedPort = unpaired.connectConsolePort();
  await new Promise((r) => setImmediate(r));
  assert.equal(unpaired.fetchCalls.length, 0, "unpaired extension must make zero network calls");
  unpairedPort.disconnect();

  // Draft tab preset promotes automatically when /app transitions to /app/<cid>.
  assert.equal((await unpaired.invoke({ type: "SET_DRAFT_MODE", tabId: 1, mode: "review" })).ok, true);
  unpaired.tabs[0].url = "https://gemini.google.com/app/promoted_chat_1";
  await unpaired.fireTabUpdated(1, { url: unpaired.tabs[0].url }, unpaired.tabs[0]);
  assert.equal(unpaired.storageData.conversations.promoted_chat_1.mode, "review");

  // 2. Opt-in paired flow + Port-scoped SSE abort on disconnect.
  let streamSignal = null;
  let killedCallId = "";
  let decidedApproval = null;
  const sw = createSWHarness({
    fetchHandler: async (url, init) => {
      if (url.endsWith("/api/v1/plugin/device/code")) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ device_code: "dc_1", user_code: "ABCD-1234", verification_uri: "https://graft.example.com/console/app" }) };
      }
      if (url.endsWith("/api/v1/plugin/device/token")) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ token: "gplg1_tok", plugin_id: "plg_1" }) };
      }
      if (url.endsWith("/api/v1/plugin/token/rotate")) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ token: "gplg1_rot" }) };
      }
      if (url.endsWith("/api/v1/plugin/snapshot")) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({
            agents: [{
              id: "agt_1",
              name: "win-dev",
              status: "online",
              os: "windows",
              sandbox_tier: "unsandboxed_trusted",
              capabilities_ext: ["sse_hello_v1", "webrtc_view_disabled"],
              plugin_tools: [{ name: "ext_blender_look", plugin: "blender", risk_tier: "B" }],
            }],
            active_calls: [{ call_id: "call_9", agent_id: "agt_1", agent_name: "win-dev", workspace_id: "ws_9", tool: "run_tests", risk_tier: "C", started_at_ms: 1735550001000 }],
            pending_approvals: [{ approval_id: "apr_9", agent_id: "agt_1", agent_name: "win-dev", tool: "github_merge_pr", risk_tier: "C", summary: "merge PR #12", expires_at_ms: 1735550300000 }],
            recent_calls: [{ call_id: "call_8", agent_id: "agt_1", agent_name: "win-dev", tool: "read_file", status: "ok", started_at_ms: 1735549999000, duration_ms: 42 }],
            policy_revision: 3,
          }),
        };
      }
      if (url.endsWith("/api/v1/plugin/stream")) {
        streamSignal = init.signal;
        return {
          ok: true,
          status: 200,
          body: {
            getReader: () => ({
              read: () => new Promise((_resolve, reject) => {
                init.signal.addEventListener("abort", () => reject(new Error("aborted")));
              }),
              releaseLock: () => {},
            }),
          },
        };
      }
      if (url.includes("/calls/call_9/cancel")) {
        killedCallId = "call_9";
        return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true }) };
      }
      if (url.includes("/approvals/apr_9/decide")) {
        decidedApproval = JSON.parse(init.body);
        return { ok: true, status: 200, text: async () => JSON.stringify({ ok: true }) };
      }
      return { ok: true, status: 200, text: async () => "{}" };
    },
  });

  // Content script tab sender is strictly blocked from Console actions.
  const tabSender = { id: "ext-test-id", tab: { id: 1 }, url: "https://gemini.google.com/app/x" };
  assert.deepEqual({ ...(await sw.invoke({ type: "CONSOLE_KILL_CALL", callId: "call_9" }, tabSender)) }, { ok: false, error: "forbidden_sender" });

  const start = await sw.invoke({ type: "CONSOLE_PAIR_START", baseURL: "https://graft.example.com" });
  assert.equal(start.ok, true);
  assert.equal(start.pairing.user_code, "ABCD-1234");

  const port = sw.connectConsolePort();
  const polled = await sw.invoke({ type: "CONSOLE_PAIR_POLL", baseURL: "https://graft.example.com", deviceCode: "dc_1" });
  assert.equal(polled.ok, true);
  assert.equal(polled.status, "paired");
  await new Promise((r) => setImmediate(r));

  assert.equal(sw.storageData.syncedPluginTools.ext_blender_look.riskTier, "B");
  assert.deepEqual(
    sw.storageData.consoleSnapshot.agents[0].capabilities_ext,
    ["sse_hello_v1", "webrtc_view_disabled"],
    "sanitizeConsoleSnapshot must preserve capabilities_ext for pre-connect webrtc_view_disabled detection",
  );
  assert.equal(sw.storageData.consoleSnapshot.pending_approvals[0].approval_id, "apr_9");
  assert.equal(sw.storageData.consoleSnapshot.pending_approvals[0].summary, "merge PR #12");
  assert.equal(sw.storageData.consoleSnapshot.pending_approvals[0].expires_at_ms, 1735550300000);
  assert.equal(sw.storageData.consoleSnapshot.active_calls[0].workspace_id, "ws_9");
  assert.equal(sw.storageData.consoleSnapshot.active_calls[0].started_at_ms, 1735550001000);
  assert.equal(sw.storageData.consoleSnapshot.recent_calls[0].call_id, "call_8");
  assert.equal(sw.storageData.consoleSnapshot.recent_calls[0].started_at_ms, 1735549999000);
  assert.equal(sw.badges.at(-1).text, "!1", "pending approval must show !1 badge");
  assert.ok(streamSignal && !streamSignal.aborted, "SSE stream must open while Side Panel port is connected");

  assert.equal((await sw.invoke({ type: "CONSOLE_KILL_CALL", callId: "call_9" })).ok, true);
  assert.equal(killedCallId, "call_9");
  assert.equal((await sw.invoke({ type: "CONSOLE_DECIDE_APPROVAL", approvalId: "apr_9", decision: "allow" })).ok, true);
  assert.equal(decidedApproval.decision, "allow");
  assert.equal((await sw.invoke({ type: "CONSOLE_ROTATE_TOKEN" })).ok, true);
  assert.equal(sw.storageData.consoleAuth.token, "gplg1_rot");

  // Disconnecting Side Panel port immediately aborts SSE stream.
  port.disconnect();
  assert.equal(streamSignal.aborted, true, "closing Side Panel port must abort SSE stream immediately");

  // Disconnecting Console clears token, synced tools, and revokes optional host permission.
  assert.equal((await sw.invoke({ type: "CONSOLE_DISCONNECT" })).ok, true);
  assert.equal(sw.storageData.consoleAuth, null);
  assert.deepEqual(sw.storageData.syncedPluginTools, {});
  assert.equal(sw.removedPermissions.length, 1);
});
