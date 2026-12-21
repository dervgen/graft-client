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

function makeFakeElement(tagName, opts = {}) {
  const attrs = new Map(Object.entries(opts.attrs || {}));
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    childNodes: [],
    parentElement: null,
    isConnected: opts.isConnected !== false,
    disabled: opts.disabled === true,
    isContentEditable: opts.isContentEditable === true,
    shadowRoot: null,
    value: opts.value || "",
    _listeners: new Map(),
    _clicked: 0,
    _rect: opts.rect || { width: 100, height: 32 },
    getAttribute(name) {
      return attrs.has(name) ? attrs.get(name) : null;
    },
    hasAttribute(name) {
      return attrs.has(name);
    },
    setAttribute(name, val) {
      attrs.set(name, String(val));
    },
    removeAttribute(name) {
      attrs.delete(name);
    },
    matches(selector) {
      return selector.split(",").some((part) => {
        const s = part.trim();
        if (s === '[role="dialog"]') return attrs.get("role") === "dialog";
        if (s === '[role="alertdialog"]') return attrs.get("role") === "alertdialog";
        if (s === "mat-dialog-container") return el.tagName === "MAT-DIALOG-CONTAINER";
        if (s === "dialog[open]") return el.tagName === "DIALOG" && attrs.has("open");
        if (s === "button") return el.tagName === "BUTTON";
        if (s === '[role="button"]') return attrs.get("role") === "button";
        if (s === 'input[type="button"]') return el.tagName === "INPUT" && attrs.get("type") === "button";
        if (s === 'input[type="submit"]') return el.tagName === "INPUT" && attrs.get("type") === "submit";
        if (s === '[contenteditable="true"]') return attrs.get("contenteditable") === "true";
        if (s === '[contenteditable=""]') return attrs.get("contenteditable") === "";
        if (s === '[contenteditable="plaintext-only"]') return attrs.get("contenteditable") === "plaintext-only";
        if (s === "[hidden]") return attrs.has("hidden");
        if (s === "[inert]") return attrs.has("inert");
        if (s === '[aria-hidden="true"]') return attrs.get("aria-hidden") === "true";
        return el.tagName === s.toUpperCase();
      });
    },
    closest(selector) {
      let cur = el;
      while (cur) {
        if (cur.matches && cur.matches(selector)) return cur;
        cur = cur.parentElement;
      }
      return null;
    },
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const child of node.childNodes || []) {
          if (child.nodeType === 1) {
            if (child.matches(selector)) out.push(child);
            walk(child);
          }
        }
      };
      walk(el);
      return out;
    },
    querySelector(selector) {
      return el.querySelectorAll(selector)[0] || null;
    },
    getRootNode() {
      let cur = el;
      while (cur.parentElement) cur = cur.parentElement;
      return cur._rootNode || cur;
    },
    getBoundingClientRect() {
      return el._rect;
    },
    append(...children) {
      for (const c of children) {
        if (typeof c === "string") {
          el.childNodes.push({ nodeType: 3, nodeValue: c, parentElement: el });
        } else {
          c.parentElement = el;
          el.childNodes.push(c);
        }
      }
    },
    click() {
      el._clicked += 1;
    },
    get textContent() {
      return el.childNodes.map((c) => (c.nodeType === 3 ? c.nodeValue : c.textContent)).join("");
    },
    get innerText() {
      return el.textContent;
    },
  };
  return el;
}

function attachShadow(host, children) {
  const sr = {
    nodeType: 11,
    host,
    childNodes: [],
    querySelectorAll(selector) {
      const out = [];
      const walk = (node) => {
        for (const child of node.childNodes || []) {
          if (child.nodeType === 1) {
            if (child.matches(selector)) out.push(child);
            walk(child);
          }
        }
      };
      walk(sr);
      return out;
    },
  };
  for (const c of children) {
    c.parentElement = null;
    c._rootNode = sr;
    sr.childNodes.push(c);
  }
  host.shadowRoot = sr;
  return sr;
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
    getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" }),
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
        const rel = p.replace(/^\.\.\//, "");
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
