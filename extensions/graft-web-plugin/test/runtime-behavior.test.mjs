import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { DEFAULT_COMPUTED_STYLE, makeElement as makeFakeElement, attachShadow } from "./helpers/mock-dom.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function readExt(rel) {
  return fs.readFileSync(path.join(extDir, rel), "utf8");
}

function setupContentEnv({ pathname, initialStorage, deferGet }) {
  const storageListeners = [];
  const messageListeners = [];
  const timers = [];
  const sentMessages = [];
  let observerCallback = null;
  const docEl = makeFakeElement("html");
  const document = {
    title: "Test Chat - Google Gemini",
    documentElement: docEl,
    hidden: false,
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    addEventListener: () => {},
  };
  const location = { origin: "https://gemini.google.com", pathname };
  let getResolver = null;

  const chrome = {
    runtime: {
      id: "ext-test-id",
      sendMessage: async (msg) => {
        sentMessages.push(msg);
        return { ok: true };
      },
      onMessage: { addListener: (fn) => messageListeners.push(fn) },
    },
    storage: {
      local: {
        get: () =>
          deferGet
            ? new Promise((resolve) => {
                getResolver = () => resolve(initialStorage);
              })
            : Promise.resolve(initialStorage),
      },
      onChanged: { addListener: (fn) => storageListeners.push(fn) },
    },
  };

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    URL,
    document,
    location,
    chrome,
    CustomEvent: class CustomEvent {
      constructor(type) {
        this.type = type;
      }
    },
    MutationObserver: class MutationObserver {
      constructor(cb) {
        observerCallback = cb;
      }
      observe() {}
      disconnect() {}
    },
    getComputedStyle: () => DEFAULT_COMPUTED_STYLE,
    setTimeout: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimeout: () => {},
  };
  sandbox.window = { addEventListener: () => {}, dispatchEvent: () => {} };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;

  const ctx = vm.createContext(sandbox);
  for (const rel of [
    "shared/i18n.js",
    "shared/tools.js",
    "shared/modes.js",
    "shared/matcher.js",
    "content/content.js",
  ]) {
    vm.runInContext(readExt(rel), ctx, { filename: rel });
  }

  return {
    docEl,
    location,
    sentMessages,
    timers,
    setTitle: (t) => { document.title = t; },
    resolveGet: () => getResolver && getResolver(),
    emitMutations: (records) => observerCallback && observerCallback(records),
    emitStorageChange: (changes) => {
      for (const fn of storageListeners) fn(changes, "local");
    },
    sendMessage: (msg) =>
      new Promise((resolve) => {
        for (const fn of messageListeners) {
          fn(msg, { id: "ext-test-id" }, resolve);
        }
      }),
  };
}

test("content.js joins split inline spans, pierces shadow/<slot>, and blocks contenteditable app spoofing", async () => {
  const env = setupContentEnv({
    pathname: "/app/chat1234",
    initialStorage: { settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 } },
  });
  await new Promise((resolve) => setImmediate(resolve));

  // 1. Split inline Tier-C tool name must still block approval.
  const dialogSplitC = makeFakeElement("div", { attrs: { role: "dialog" } });
  const textC = makeFakeElement("div");
  const s1 = makeFakeElement("span");
  s1.append("github_");
  const s2 = makeFakeElement("span");
  s2.append("merge_pr");
  textC.append("Allow graft to call read_file and ", s1, s2, "?");
  const denyC = makeFakeElement("button");
  denyC.append("Deny");
  const allowC = makeFakeElement("button");
  allowC.append("Allow once");
  dialogSplitC.append(textC, denyC, allowC);
  env.docEl.append(dialogSplitC);

  const resC = await env.sendMessage({ type: "RESCAN_NOW" });
  assert.equal(resC.summary.matched, 1);
  assert.equal(env.timers.filter((fn) => fn !== undefined).length, 1); // initial bootstrap scan only
  env.docEl.childNodes.length = 0;

  // 2. Shadow DOM + <slot> hiding Tier-C tool must block approval.
  const dialogShadow = makeFakeElement("div", { attrs: { role: "dialog" } });
  const host = makeFakeElement("my-card");
  const slotted = makeFakeElement("span");
  slotted.append("github_merge_pr");
  host.append(slotted);
  const slotEl = makeFakeElement("slot");
  slotEl.assignedNodes = () => [slotted];
  const shadowText = makeFakeElement("div");
  shadowText.append("Allow graft to run read_file and ", slotEl);
  attachShadow(host, [shadowText]);
  const denyS = makeFakeElement("button");
  denyS.append("Deny");
  const allowS = makeFakeElement("button");
  allowS.append("Allow once");
  dialogShadow.append(host, denyS, allowS);
  env.docEl.append(dialogShadow);

  const diagS = await env.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diagS.candidates[0].action, "skip");
  assert.equal(diagS.candidates[0].reason, "blocked_by_policy");
  assert.equal(diagS.candidates[0].blockedTool, "github_merge_pr");
  env.docEl.childNodes.length = 0;

  // 3. Bare contenteditable cannot spoof appName.
  const dialogCE = makeFakeElement("div", { attrs: { role: "dialog" } });
  const ce = makeFakeElement("div", { attrs: { contenteditable: "" }, isContentEditable: true });
  ce.append("graft");
  dialogCE.append("Allow OtherApp to call read_file in ", ce);
  const denyCE = makeFakeElement("button");
  denyCE.append("Deny");
  const allowCE = makeFakeElement("button");
  allowCE.append("Allow once");
  dialogCE.append(denyCE, allowCE);
  env.docEl.append(dialogCE);

  const diagCE = await env.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diagCE.candidates[0].action, "ignore");
  assert.equal(diagCE.candidates[0].reason, "not_graft_prompt");
  env.docEl.childNodes.length = 0;

  // 4. Split inline Tier-A tool IS detected and approved.
  const dialogSplitA = makeFakeElement("div", { attrs: { role: "dialog" } });
  const a1 = makeFakeElement("span");
  a1.append("read_");
  const a2 = makeFakeElement("span");
  a2.append("file");
  const textA = makeFakeElement("div");
  textA.append("Allow graft to call ", a1, a2, "?");
  const denyA = makeFakeElement("button");
  denyA.append("Deny");
  const allowA = makeFakeElement("button");
  allowA.append("Allow once");
  dialogSplitA.append(textA, denyA, allowA);
  env.docEl.append(dialogSplitA);

  await env.sendMessage({ type: "RESCAN_NOW" });
  const clickTimer = env.timers.at(-1);
  clickTimer();
  assert.equal(allowA._clicked, 1);
});

test("content.js preserves loaded settings across concurrent conversation updates and cancels click on pushState to Review", async () => {
  const env = setupContentEnv({
    pathname: "/app/chat_auto",
    deferGet: true,
    initialStorage: {
      settings: { enabled: false, defaultMode: "review", clickDelayMs: 50 },
      conversations: { chat_review: { cid: "chat_review", mode: "review", watched: false } },
    },
  });

  // Update conversations BEFORE initial storage.get resolves.
  env.emitStorageChange({
    conversations: {
      newValue: {
        chat_auto: { cid: "chat_auto", mode: "auto", watched: false },
        chat_review: { cid: "chat_review", mode: "review", watched: false },
      },
    },
  });
  env.resolveGet();
  await new Promise((resolve) => setImmediate(resolve));

  const status = await env.sendMessage({ type: "GET_TAB_STATUS" });
  assert.equal(status.cid, "chat_auto", "content script must parse conversation ID from pathname");
  assert.equal(status.keepaliveActive, false, "enabled:false from storage must not be dropped");

  // Enable auto mode and schedule a click, then simulate SPA pushState to a Review chat before timer fires.
  env.emitStorageChange({
    settings: { newValue: { enabled: true, defaultMode: "auto", clickDelayMs: 50 } },
  });
  const dialog = makeFakeElement("div", { attrs: { role: "dialog" } });
  const body = makeFakeElement("div");
  body.append("Allow graft to call read_file?");
  const deny = makeFakeElement("button");
  deny.append("Deny");
  const allow = makeFakeElement("button");
  allow.append("Allow once");
  dialog.append(body, deny, allow);
  env.docEl.append(dialog);

  await env.sendMessage({ type: "RESCAN_NOW" });
  const pendingClick = env.timers.at(-1);
  env.location.pathname = "/app/chat_review";
  pendingClick();
  assert.equal(allow._clicked, 0, "click must be cancelled after SPA navigation into Review chat");
});

test("content.js avoids poisoning new conversation cid with stale document.title during SPA pushState", async () => {
  const env = setupContentEnv({
    pathname: "/app/chat_alpha",
    initialStorage: { settings: { enabled: true, defaultMode: "auto" } },
  });
  await new Promise((resolve) => setImmediate(resolve));
  const initialMeta = env.sentMessages.filter((m) => m.type === "SYNC_TAB_META").at(-1);
  assert.equal(initialMeta.cid, "chat_alpha");
  assert.equal(initialMeta.title, "Test Chat");

  // Simulate pushState to chat_beta while document.title still reflects chat_alpha.
  env.location.pathname = "/app/chat_beta";
  const statusStale = await env.sendMessage({ type: "GET_TAB_STATUS" });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(statusStale.cid, "chat_beta");
  assert.equal(statusStale.title, "", "stale title from chat_alpha must not leak to chat_beta");
  const betaStaleMeta = env.sentMessages.filter((m) => m.type === "SYNC_TAB_META").at(-1);
  assert.equal(betaStaleMeta.cid, "chat_beta");
  assert.equal(betaStaleMeta.title, "", "SYNC_TAB_META must not carry chat_alpha title onto chat_beta");

  // Once document.title updates to chat_beta's real title, report it cleanly.
  env.docEl.ownerDocument = null;
  await env.sendMessage({ type: "RESCAN_NOW" });
  const betaMetaCountBefore = env.sentMessages.filter((m) => m.type === "SYNC_TAB_META" && m.cid === "chat_beta").length;
  // Mutate document title via GET_TAB_STATUS helper check in same sandbox.
  env.setTitle("Beta Real Title - Google Gemini");
  const statusFresh = await env.sendMessage({ type: "GET_TAB_STATUS" });
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(statusFresh.title, "Beta Real Title");
  const betaMetaAfter = env.sentMessages.filter((m) => m.type === "SYNC_TAB_META" && m.cid === "chat_beta");
  assert.equal(betaMetaAfter.length, betaMetaCountBefore + 1);
  assert.equal(betaMetaAfter.at(-1).title, "Beta Real Title");
});

test("content.js MutationObserver rescans on text updates inside dialogs and tracked inline cards only", async () => {
  const env = setupContentEnv({
    pathname: "/app/chat_mut",
    initialStorage: { settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 } },
  });
  await new Promise((resolve) => setImmediate(resolve));
  // Drain bootstrap's initial throttled scan so scanScheduled resets to false.
  while (env.timers.length > 0) env.timers.shift()();

  const timersBefore = env.timers.length;
  const outsideText = { nodeType: 3, parentElement: makeFakeElement("p") };
  env.emitMutations([{ type: "characterData", target: outsideText }]);
  assert.equal(env.timers.length, timersBefore, "streaming text outside prompts must not schedule scans");

  const card = makeFakeElement("section");
  const cardText = makeFakeElement("span");
  cardText.append("Loading...");
  const deny = makeFakeElement("button");
  deny.append("Deny");
  const allow = makeFakeElement("button");
  allow.append("Allow once");
  card.append(cardText, deny, allow);
  env.docEl.append(card);

  await env.sendMessage({ type: "RESCAN_NOW" });
  const textNode = cardText.childNodes[0];
  env.emitMutations([{ type: "characterData", target: textNode }]);
  assert.equal(env.timers.length, timersBefore + 1, "text update inside tracked inline card must trigger rescan");
  env.timers.at(-1)();

  const dialog = makeFakeElement("div", { attrs: { role: "dialog" } });
  const dBody = makeFakeElement("div");
  dialog.append(dBody);
  env.docEl.append(dialog);
  env.emitMutations([{ type: "childList", target: dBody, addedNodes: [], removedNodes: [] }]);
  assert.equal(env.timers.length, timersBefore + 2, "childList update inside dialog must trigger rescan");
});

test("service-worker serializes tab grouping, keeps stats consistent, and preserves foreign tab groups", async () => {
  const storageData = {
    settings: { enabled: true, autoTabGroup: true, tabGroupTitle: "Web Antigravity", preventTabDiscard: true },
    conversations: {
      conv_t1: { cid: "conv_t1", mode: "turbo", watched: true, url: "https://gemini.google.com/app/conv_t1" },
      conv_t2: { cid: "conv_t2", mode: "turbo", watched: true, url: "https://gemini.google.com/app/conv_t2" },
    },
    stats: { approved: 0, alwaysAllowed: 0, singleAllowed: 0, skipped: 0, dryRunHits: 0 },
    logs: [],
  };
  const tabs = [
    { id: 1, windowId: 10, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/conv_t1" },
    { id: 2, windowId: 10, groupId: -1, autoDiscardable: true, url: "https://gemini.google.com/app/conv_t2" },
  ];
  const groups = [];
  const ungrouped = [];
  let nextGroupId = 100;
  let onMessageFn = null;

  const chrome = {
    runtime: {
      id: "ext-test-id",
      onInstalled: { addListener: () => {} },
      onStartup: { addListener: () => {} },
      onMessage: { addListener: (fn) => { onMessageFn = fn; } },
    },
    action: { setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {} },
    sidePanel: { setPanelBehavior: async () => {} },
    alarms: { get: async () => null, create: async () => {}, clear: async () => {}, onAlarm: { addListener: () => {} } },
    storage: {
      local: {
        get: async (keys) => {
          const arr = Array.isArray(keys) ? keys : keys ? [keys] : Object.keys(storageData);
          const out = {};
          for (const k of arr) if (k in storageData) out[k] = structuredClone(storageData[k]);
          return out;
        },
        set: async (updates) => {
          for (const [k, v] of Object.entries(updates)) storageData[k] = structuredClone(v);
        },
      },
      onChanged: { addListener: () => {} },
    },
    tabGroups: {
      query: async ({ windowId, title }) => {
        await Promise.resolve();
        return groups.filter((g) => g.windowId === windowId && g.title === title);
      },
      update: async (id, props) => {
        const g = groups.find((x) => x.id === id);
        if (g) Object.assign(g, props);
      },
    },
    tabs: {
      query: async () => tabs.map((t) => ({ ...t })),
      get: async (id) => tabs.find((t) => t.id === id),
      update: async (id, props) => {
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
        ungrouped.push(tid);
        const t = tabs.find((x) => x.id === tid);
        if (t) t.groupId = -1;
      },
      onUpdated: { addListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
  };

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    chrome,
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

  const invoke = (msg) =>
    new Promise((resolve) => {
      onMessageFn(msg, { id: "ext-test-id" }, resolve);
    });

  await Promise.all([
    invoke({ type: "SYNC_PROTECTION_NOW" }),
    invoke({ type: "SYNC_PROTECTION_NOW" }),
    invoke({ type: "GROUP_TAB_NOW", tabId: 1 }),
  ]);
  assert.equal(groups.length, 1, "concurrent grouping must create only one tab group");

  // Mismatched statField vs logEntry.action must derive stats from logEntry.action.
  await invoke({
    type: "RECORD_OUTCOME",
    statField: "skipped",
    logEntry: { action: "approve", buttonKind: "always", tools: ["read_file"], riskTier: "A" },
  });
  assert.equal(storageData.stats.approved, 1);
  assert.equal(storageData.stats.alwaysAllowed, 1);
  assert.equal(storageData.stats.skipped, 0);

  // Removing a conversation in a user's unrelated tab group must not ungroup it.
  groups.push({ id: 999, windowId: 10, title: "User Group" });
  tabs[1].groupId = 999;
  await invoke({ type: "REMOVE_CONVERSATION", cid: "conv_t2", ungroup: true });
  assert.deepEqual(ungrouped, []);
  assert.equal(tabs[1].autoDiscardable, true);
});

test("page-bridge.js respects cancelAnimationFrame inside batch flush and clears unobserve notifications", async () => {
  const microtasks = [];
  let nativeRafSeq = 1;
  const docEl = {
    getAttribute: (name) => (name === "data-web-antigravity-active" ? "1" : null),
  };
  const DocumentProto = {};
  Object.defineProperty(DocumentProto, "hidden", { configurable: true, get: () => true });
  Object.defineProperty(DocumentProto, "visibilityState", { configurable: true, get: () => "hidden" });
  const document = Object.create(DocumentProto);
  document.documentElement = docEl;
  document.addEventListener = () => {};

  class NativeIO {
    constructor(cb) {
      this._cb = cb;
      this.root = null;
      this.rootMargin = "0px";
      this.thresholds = [0];
    }
    observe() {}
    unobserve() {}
    disconnect() {}
    takeRecords() {
      return [];
    }
  }

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    Document: { prototype: DocumentProto },
    document,
    location: { pathname: "/app/test" },
    performance: { now: () => 42 },
    DOMRectReadOnly: class {
      constructor(x, y, w, h) {
        this.x = x;
        this.y = y;
        this.width = w;
        this.height = h;
      }
    },
    MutationObserver: class {
      observe() {}
    },
    IntersectionObserver: NativeIO,
    navigator: {},
    queueMicrotask: (fn) => microtasks.push(fn),
    setTimeout: () => 1,
    clearTimeout: () => {},
  };
  sandbox.window = {
    innerWidth: 1280,
    innerHeight: 800,
    requestAnimationFrame: () => nativeRafSeq++,
    cancelAnimationFrame: () => {},
    setTimeout: () => 1,
    addEventListener: () => {},
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(readExt("content/page-bridge.js"), ctx, { filename: "content/page-bridge.js" });

  // 1. Cancel sibling rAF from inside first callback.
  const fired = [];
  let id2;
  sandbox.window.requestAnimationFrame(() => {
    fired.push(1);
    sandbox.window.cancelAnimationFrame(id2);
  });
  id2 = sandbox.window.requestAnimationFrame(() => {
    fired.push(2);
  });
  while (microtasks.length > 0) microtasks.shift()();
  assert.deepEqual(fired, [1]);

  // 2. Unobserve + re-observe fires again on hidden tab.
  const seen = [];
  const io = new sandbox.IntersectionObserver((entries) => seen.push(entries.length));
  const target = { isConnected: true, getBoundingClientRect: () => ({ width: 20, height: 20 }) };
  io.observe(target);
  while (microtasks.length > 0) microtasks.shift()();
  assert.equal(seen.length, 1);

  io.unobserve(target);
  io.observe(target);
  while (microtasks.length > 0) microtasks.shift()();
  assert.equal(seen.length, 2);
});
