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

function makePanelElement(tag, id = "") {
  const attrs = new Map();
  const listeners = new Map();
  const classes = new Set();
  const el = {
    nodeType: 1,
    tagName: tag.toUpperCase(),
    id,
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    hidden: false,
    open: false,
    tabIndex: 0,
    title: "",
    placeholder: "",
    dataset: {},
    parentElement: null,
    children: [],
    options: [],
    classList: {
      add: (...names) => names.forEach((n) => classes.add(n)),
      remove: (...names) => names.forEach((n) => classes.delete(n)),
      toggle: (name, force) => {
        if (force === undefined) {
          if (classes.has(name)) classes.delete(name);
          else classes.add(name);
        } else if (force) {
          classes.add(name);
        } else {
          classes.delete(name);
        }
      },
      contains: (name) => classes.has(name),
    },
    setAttribute: (k, v) => {
      attrs.set(k, String(v));
      if (k === "data-tab") el.dataset.tab = String(v);
      if (k === "data-tier") el.dataset.tier = String(v);
      if (k === "data-focus-key") el.dataset.focusKey = String(v);
    },
    getAttribute: (k) => (attrs.has(k) ? attrs.get(k) : null),
    addEventListener: (type, fn) => {
      const arr = listeners.get(type) || [];
      arr.push(fn);
      listeners.set(type, arr);
    },
    dispatch: async (type, event = {}) => {
      const ev = { preventDefault: () => {}, target: el, ...event };
      for (const fn of listeners.get(type) || []) {
        await fn(ev);
      }
    },
    append: (...nodes) => {
      for (const n of nodes) {
        n.parentElement = el;
        el.children.push(n);
        if (el.tagName === "SELECT" && n.tagName === "OPTION") {
          el.options.push(n);
          if (n.selected) el.value = n.value;
        }
      }
      if (el.tagName === "SELECT" && el.options.length > 0 && !el.value) {
        el.value = el.options[0].value;
      }
    },
    replaceChildren: (...nodes) => {
      el.children = [];
      el.options = [];
      if (nodes.length > 0) el.append(...nodes);
    },
    contains: (target) => {
      let cur = target;
      while (cur) {
        if (cur === el) return true;
        cur = cur.parentElement;
      }
      return false;
    },
    focus: () => {
      if (el._ownerDoc) el._ownerDoc.activeElement = el;
    },
    querySelectorAll: (selector) => {
      const out = [];
      const matches = (node) => {
        if (selector === ".tab-btn") return node.className.split(/\s+/).includes("tab-btn");
        if (selector === ".scope-btn") return node.className.split(/\s+/).includes("scope-btn");
        if (selector === "[data-i18n]") return node.getAttribute("data-i18n") !== null;
        if (selector === "details[data-tier]") return node.tagName === "DETAILS" && node.dataset.tier !== undefined;
        if (selector === "[data-focus-key]") return node.dataset.focusKey !== undefined;
        if (selector.startsWith('[data-focus-key="') && selector.endsWith('"]')) {
          const expected = selector.slice(17, -2);
          return node.dataset.focusKey === expected;
        }
        return false;
      };
      const walk = (node) => {
        for (const c of node.children || []) {
          if (matches(c)) out.push(c);
          walk(c);
        }
      };
      walk(el);
      return out;
    },
    querySelector: (selector) => el.querySelectorAll(selector)[0] || null,
  };
  return el;
}

function buildDocumentFromPanelHTML() {
  const html = readExt("sidepanel/panel.html");
  const byId = new Map();
  const root = makePanelElement("body");
  const docEl = makePanelElement("html");
  const document = {
    documentElement: docEl,
    activeElement: null,
    createElement: (tag) => {
      const el = makePanelElement(tag);
      el._ownerDoc = document;
      return el;
    },
    getElementById: (id) => byId.get(id) || null,
    querySelectorAll: (sel) => root.querySelectorAll(sel),
  };

  for (const m of html.matchAll(/<([a-z0-9-]+)([^>]*\bid="([^"]+)"[^>]*)>/gi)) {
    const [, tag, rawAttrs, id] = m;
    const el = document.createElement(tag);
    el.id = id;
    const cls = rawAttrs.match(/\bclass="([^"]+)"/);
    if (cls) el.className = cls[1];
    const dataTab = rawAttrs.match(/\bdata-tab="([^"]+)"/);
    if (dataTab) el.setAttribute("data-tab", dataTab[1]);
    const dataScope = rawAttrs.match(/\bdata-scope="([^"]+)"/);
    if (dataScope) {
      el.setAttribute("data-scope", dataScope[1]);
      el.dataset.scope = dataScope[1];
    }
    const dataI18n = rawAttrs.match(/\bdata-i18n="([^"]+)"/);
    if (dataI18n) el.setAttribute("data-i18n", dataI18n[1]);
    byId.set(id, el);
    root.append(el);
  }
  const manualMode = byId.get("manual-conv-mode");
  for (const m of ["turbo", "auto", "ask", "review"]) {
    const opt = document.createElement("option");
    opt.value = m;
    manualMode.append(opt);
  }
  manualMode.value = "turbo";
  return { document, byId };
}

async function createPanelHarness(initial = {}) {
  const { document, byId } = buildDocumentFromPanelHTML();
  const storageData = structuredClone({
    settings: initial.settings || { enabled: true, defaultMode: "auto", language: "en" },
    conversations: initial.conversations || {},
    stats: initial.stats || { approved: 0, alwaysAllowed: 0, singleAllowed: 0, skipped: 0, dryRunHits: 0 },
    logs: initial.logs || [],
    lastDiagnostic: initial.lastDiagnostic || null,
  });
  const storageListeners = [];
  const activatedListeners = [];
  const sentMessages = [];
  const timers = [];
  let failStorageSet = false;
  let sendMessageHandler = initial.sendMessageHandler || (async () => ({ ok: true }));
  let tabsQueryHandler =
    initial.tabsQueryHandler ||
    (async () => [{ id: 1, url: "https://gemini.google.com/app/conv_active", title: "Active Chat" }]);

  const chrome = {
    runtime: {
      id: "ext-test-id",
      sendMessage: async (msg) => {
        sentMessages.push(msg);
        return sendMessageHandler(msg);
      },
    },
    tabs: {
      query: (q) => tabsQueryHandler(q),
      sendMessage: async () => ({ ok: true, title: "Active Chat" }),
      onActivated: { addListener: (fn) => activatedListeners.push(fn) },
      onUpdated: { addListener: () => {} },
    },
    windows: {
      WINDOW_ID_NONE: -1,
      onFocusChanged: { addListener: () => {} },
    },
    storage: {
      local: {
        get: async (keys) => {
          const arr = Array.isArray(keys) ? keys : [keys];
          const out = {};
          for (const k of arr) if (k in storageData) out[k] = structuredClone(storageData[k]);
          return out;
        },
        set: async (updates) => {
          if (failStorageSet) throw new Error("quota");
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
  };

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    document,
    chrome,
    CSS: { escape: (s) => s },
    URL,
    Date,
    Set,
    Map,
    Promise,
    Object,
    Array,
    Number,
    String,
    Boolean,
    navigator: { language: "en-US", clipboard: { writeText: async () => {} } },
    setTimeout: (fn) => {
      const entry = { id: timers.length + 1, fn, cleared: false };
      timers.push(entry);
      return entry.id;
    },
    clearTimeout: (id) => {
      const e = timers.find((t) => t.id === id);
      if (e) e.cleared = true;
    },
  };
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  const ctx = vm.createContext(sandbox);
  for (const rel of [
    "shared/i18n.js",
    "shared/tools.js",
    "shared/modes.js",
    "shared/matcher.js",
    "sidepanel/panel-render-tasks.js",
    "sidepanel/panel-render-policy.js",
    "sidepanel/panel-events.js",
    "sidepanel/panel.js",
  ]) {
    vm.runInContext(readExt(rel), ctx, { filename: rel });
  }
  await new Promise((r) => setImmediate(r));

  return {
    document,
    byId,
    storageData,
    sentMessages,
    timers,
    setFailStorageSet: (v) => { failStorageSet = v; },
    setTabsQueryHandler: (fn) => { tabsQueryHandler = fn; },
    setSendMessageHandler: (fn) => { sendMessageHandler = fn; },
    emitStorageChange: (changes) => {
      for (const fn of storageListeners) fn(changes, "local");
    },
    emitTabActivated: async () => {
      for (const fn of activatedListeners) fn();
      await new Promise((r) => setImmediate(r));
    },
    flush: () => new Promise((r) => setImmediate(r)),
  };
}

function findButtons(root, out = []) {
  for (const c of root.children || []) {
    if (c.tagName === "BUTTON") out.push(c);
    findButtons(c, out);
  }
  return out;
}

function findByClass(root, cls, out = []) {
  for (const c of root.children || []) {
    if (c.className && c.className.split(/\s+/).includes(cls)) out.push(c);
    findByClass(c, cls, out);
  }
  return out;
}

test("sidepanel skips rebuilding Policy DOM on log/stats-only storage updates", async () => {
  const p = await createPanelHarness();
  const tiersContainer = p.byId.get("tiers-container");
  const firstBoxRef = tiersContainer.children[0];
  assert.ok(firstBoxRef);

  p.emitStorageChange({
    stats: { newValue: { approved: 3, alwaysAllowed: 2, singleAllowed: 1, skipped: 0, dryRunHits: 0 } },
    logs: { newValue: [{ ts: new Date().toISOString(), action: "approve", buttonKind: "always", tools: ["read_file"], riskTier: "A" }] },
  });
  assert.equal(tiersContainer.children[0], firstBoxRef, "logs/stats update must not tear down Policy tab DOM");
  assert.equal(p.byId.get("stat-approved").textContent, "3");
});

test("sidepanel Tasks tab rolls back failed watch/mode updates, locks watchCb in turbo, and validates manual add", async () => {
  const p = await createPanelHarness({
    conversations: {
      conv_active: { cid: "conv_active", mode: "turbo", watched: true, url: "https://gemini.google.com/app/conv_active", title: "Turbo Chat" },
      conv_other: { cid: "conv_other", mode: "auto", watched: false, url: "https://gemini.google.com/app/conv_other", title: "Other Chat" },
    },
    sendMessageHandler: async () => ({ ok: false, error: "sw_down" }),
  });

  // In turbo mode, watch checkbox is checked and disabled.
  const activeBody = p.byId.get("active-conv-body");
  const findInputs = (node, out = []) => {
    for (const c of node.children || []) {
      if (c.tagName === "INPUT" || c.tagName === "SELECT") out.push(c);
      findInputs(c, out);
    }
    return out;
  };
  const activeControls = findInputs(activeBody);
  assert.equal(activeControls[0].checked, true);
  assert.equal(activeControls[0].disabled, true);

  // Failed modeSelect change in conversation list rolls back value and shows feedback.
  const convListControls = findInputs(p.byId.get("conv-list"));
  const otherSelect = convListControls.find((el) => el.tagName === "SELECT" && el.value === "auto");
  assert.ok(otherSelect);
  otherSelect.value = "review";
  await otherSelect.dispatch("change");
  assert.equal(otherSelect.value, "auto");
  assert.match(p.byId.get("feedback").textContent, /sw_down/);

  // Invalid manual add shows error; valid manual add submits and clears input.
  p.setSendMessageHandler(async () => ({ ok: true }));
  const input = p.byId.get("manual-conv-input");
  input.value = "https://evil.example.com/app/bad123";
  await p.byId.get("manual-add-form").dispatch("submit");
  assert.match(p.byId.get("feedback").textContent, /valid Gemini/i);

  input.value = "https://gemini.google.com/app/new_chat_99";
  await p.byId.get("manual-add-form").dispatch("submit");
  assert.equal(input.value, "");
  assert.equal(p.sentMessages.at(-1).type, "SET_CONVERSATION_MODE");
  assert.equal(p.sentMessages.at(-1).cid, "new_chat_99");
  assert.equal(p.sentMessages.at(-1).watched, true);
});

test("sidepanel Policy tab manages tierOverrides badge, tool filter, Review disable, and save failure feedback", async () => {
  const p = await createPanelHarness({
    settings: { enabled: true, defaultMode: "auto", language: "en" },
  });

  // Enable Tier B checkbox -> writes tierOverrides.B = true and renders Override badge.
  const tierBCb = p.byId.get("tiers-container").querySelector('[data-focus-key="tier:B"]');
  assert.ok(tierBCb);
  tierBCb.checked = true;
  await tierBCb.dispatch("change");
  await p.flush();
  assert.deepEqual(p.storageData.settings.tierOverrides, { B: true });
  const overrideBadges = findByClass(p.byId.get("tiers-container"), "tool-override");
  assert.ok(overrideBadges.length >= 1, "overridden tier header must display Override badge");

  // Filter tools narrows rendered tool items.
  p.byId.get("tool-filter").value = "ssh_run_task";
  await p.byId.get("tool-filter").dispatch("input");
  assert.equal(findByClass(p.byId.get("tiers-container"), "tool-item").length, 1);

  // Save failure surfaces error without mutating stored settings.
  p.setFailStorageSet(true);
  p.byId.get("opt-enabled").checked = false;
  await p.byId.get("opt-enabled").dispatch("change");
  assert.equal(p.storageData.settings.enabled, true);
  assert.match(p.byId.get("feedback").textContent, /quota/);

  // Review mode disables tier and tool checkboxes.
  p.setFailStorageSet(false);
  p.byId.get("tool-filter").value = "";
  await p.byId.get("tool-filter").dispatch("input");
  const modeCards = findButtons(p.byId.get("global-mode-grid"));
  const reviewBtn = modeCards.find((b) => b.className.includes("mode-card"));
  await reviewBtn.dispatch("click");
  await p.flush();
  assert.equal(p.storageData.settings.defaultMode, "review");
  assert.equal(p.byId.get("tiers-container").querySelector('[data-focus-key="tier:A"]').disabled, true);
});

test("sidepanel History tab filters events, falls back for unknown reasons, and auto-disarms two-step Clear button", async () => {
  const p = await createPanelHarness({
    logs: [
      { ts: "2026-12-21T10:00:00.000Z", cid: "conv_active", action: "approve", buttonKind: "always", tools: ["read_file"], riskTier: "A" },
      { ts: "2026-12-21T10:01:00.000Z", cid: "conv_other", action: "skip", tools: ["github_merge_pr"], riskTier: "C", reason: "custom_unknown_reason" },
    ],
  });

  assert.equal(p.byId.get("logs-list").children.length, 2);
  const textOf = (node) =>
    [node.textContent || "", ...(node.children || []).map(textOf)].join(" ");
  assert.match(textOf(p.byId.get("logs-list").children[1]), /custom_unknown_reason/);

  p.byId.get("filter-scope").value = "current";
  await p.byId.get("filter-scope").dispatch("change");
  assert.equal(p.byId.get("logs-list").children.length, 1);

  p.byId.get("filter-scope").value = "all";
  await p.byId.get("filter-scope").dispatch("change");
  p.byId.get("filter-action").value = "skip";
  await p.byId.get("filter-action").dispatch("change");
  p.byId.get("filter-tier").value = "C";
  await p.byId.get("filter-tier").dispatch("change");
  assert.equal(p.byId.get("logs-list").children.length, 1);

  // Two-step Clear button arms and disarms after 3s timeout.
  const clearBtn = p.byId.get("btn-clear");
  await clearBtn.dispatch("click");
  assert.equal(clearBtn.dataset.confirmArmed, "1");
  assert.equal(p.sentMessages.filter((m) => m.type === "CLEAR_HISTORY").length, 0);
  const disarmTimer = p.timers.find((t) => !t.cleared);
  disarmTimer.fn();
  assert.equal(clearBtn.dataset.confirmArmed, "0");

  // Two consecutive clicks actually send CLEAR_HISTORY.
  await clearBtn.dispatch("click");
  await clearBtn.dispatch("click");
  assert.equal(p.sentMessages.filter((m) => m.type === "CLEAR_HISTORY").length, 1);

  // Reset button arms, auto-disarms after timeout, and restores defaults on double-click.
  p.byId.get("opt-dry-run").checked = true;
  await p.byId.get("opt-dry-run").dispatch("change");
  await p.flush();
  assert.equal(p.storageData.settings.dryRun, true);
  const resetBtn = p.byId.get("btn-reset");
  await resetBtn.dispatch("click");
  assert.equal(resetBtn.dataset.confirmArmed, "1");
  const resetDisarm = p.timers.filter((t) => !t.cleared).at(-1);
  resetDisarm.fn();
  assert.equal(resetBtn.dataset.confirmArmed, "0");
  await resetBtn.dispatch("click");
  await resetBtn.dispatch("click");
  await p.flush();
  assert.equal(p.storageData.settings.dryRun, false);
});

test("sidepanel serializes overlapping settings writes, rolls back failed watchCb, and guards out-of-order tab refresh", async () => {
  const p = await createPanelHarness({
    settings: { enabled: true, defaultMode: "auto", language: "en", dryRun: false, allowUnknownTools: false },
    conversations: {
      conv_active: { cid: "conv_active", mode: "auto", watched: false, url: "https://gemini.google.com/app/conv_active", title: "Active Chat" },
    },
    sendMessageHandler: async () => ({ ok: false, error: "watch_fail" }),
  });

  // Concurrent settings mutations serialize so neither write clobbers the other.
  p.byId.get("opt-dry-run").checked = true;
  p.byId.get("opt-unknown").checked = true;
  await Promise.all([
    p.byId.get("opt-dry-run").dispatch("change"),
    p.byId.get("opt-unknown").dispatch("change"),
  ]);
  await p.flush();
  assert.equal(p.storageData.settings.dryRun, true);
  assert.equal(p.storageData.settings.allowUnknownTools, true);

  // Failed watch checkbox toggle rolls back visual state and reports error.
  const activeBody = p.byId.get("active-conv-body");
  const findWatchCb = (node) => {
    for (const c of node.children || []) {
      if (c.tagName === "INPUT") return c;
      const found = findWatchCb(c);
      if (found) return found;
    }
    return null;
  };
  const watchCb = findWatchCb(activeBody);
  assert.ok(watchCb);
  watchCb.checked = true;
  await watchCb.dispatch("change");
  assert.equal(watchCb.checked, false);
  assert.match(p.byId.get("feedback").textContent, /watch_fail/);

  // Out-of-order tabs.query results must not overwrite newer active tab info.
  let resolveSlow;
  let callIdx = 0;
  p.setTabsQueryHandler(() => {
    callIdx += 1;
    if (callIdx === 1) {
      return new Promise((resolve) => {
        resolveSlow = () => resolve([{ id: 10, url: "https://gemini.google.com/app/stale_tab", title: "Stale Chat" }]);
      });
    }
    return Promise.resolve([{ id: 20, url: "https://gemini.google.com/app/fresh_tab", title: "Fresh Chat" }]);
  });
  await p.emitTabActivated(); // slow call #1
  await p.emitTabActivated(); // fast call #2
  resolveSlow();
  await p.flush();
  const textOf = (node) => [node.textContent || "", ...(node.children || []).map(textOf)].join(" ");
  assert.match(textOf(p.byId.get("active-conv-body")), /fresh_tab/);
  assert.doesNotMatch(textOf(p.byId.get("active-conv-body")), /stale_tab/);
});

test("sidepanel shows global/override scope, resets to global, clears stale feedback on cid switch, and clears turbo auto-watch", async () => {
  const p = await createPanelHarness({
    settings: { enabled: true, defaultMode: "auto", language: "en" },
    conversations: {
      conv_turbo: { cid: "conv_turbo", mode: "turbo", watched: true, url: "https://gemini.google.com/app/conv_turbo", title: "Turbo Chat" },
      conv_watched_auto: { cid: "conv_watched_auto", mode: "auto", watched: true, url: "https://gemini.google.com/app/conv_watched_auto", title: "Manual Watch" },
    },
    tabsQueryHandler: async () => [{ id: 1, url: "https://gemini.google.com/app/conv_turbo", title: "Turbo Chat" }],
  });
  const textOf = (node) => [node.textContent || "", ...(node.children || []).map(textOf)].join(" ");

  // Override conversation displays Override badge and Use global reset button.
  assert.match(textOf(p.byId.get("active-conv-body")), /Override/);
  const segBtns = findByClass(p.byId.get("active-conv-body"), "seg-btn");
  const autoBtn = segBtns.find((b) => b.textContent === "Auto");
  assert.ok(autoBtn);
  await autoBtn.dispatch("click");
  const leaveTurboMsg = p.sentMessages.at(-1);
  assert.equal(leaveTurboMsg.type, "SET_CONVERSATION_MODE");
  assert.equal(leaveTurboMsg.mode, "auto");
  assert.equal(leaveTurboMsg.watched, false, "leaving turbo must clear turbo-implied watched flag");
  assert.match(p.byId.get("feedback").textContent, /conv_tur/);

  // Switching to an unconfigured chat clears stale feedback, shows Global default, and suppresses stale previous title.
  p.setTabsQueryHandler(async () => [{ id: 1, url: "https://gemini.google.com/app/conv_fresh", title: "Turbo Chat" }]);
  await p.emitTabActivated();
  assert.equal(p.byId.get("feedback").textContent, "", "feedback from previous chat must clear on cid switch");
  assert.match(textOf(p.byId.get("active-conv-body")), /Global default/);
  assert.doesNotMatch(textOf(p.byId.get("active-conv-body")), /Turbo Chat/, "stale title from previous cid must not carry over");

  // Switching away from a non-turbo manually watched conversation preserves watched: true.
  p.setTabsQueryHandler(async () => [{ id: 2, url: "https://gemini.google.com/app/conv_watched_auto", title: "Manual Watch" }]);
  await p.emitTabActivated();
  const askBtn = findByClass(p.byId.get("active-conv-body"), "seg-btn").find((b) => b.textContent === "Ask");
  await askBtn.dispatch("click");
  assert.equal(p.sentMessages.at(-1).watched, true, "manual watched flag on non-turbo chat must stay true");

  // Clicking "Use global" resets an overridden conversation back to inherit.
  const resetGlobalBtn = findByClass(p.byId.get("active-conv-body"), "link-btn")[0];
  assert.ok(resetGlobalBtn);
  await resetGlobalBtn.dispatch("click");
  assert.equal(p.sentMessages.at(-1).mode, "inherit");
  assert.equal(p.sentMessages.at(-1).watched, true);
});

test("RFC-0036 sidepanel renders draft /app preset, Policy scope filter, Console bridge controls, and Settings policy import/export", async () => {
  const p = await createPanelHarness({
    tabsQueryHandler: async () => [{ id: 7, url: "https://gemini.google.com/app", title: "Google Gemini" }],
    sendMessageHandler: async (msg) => {
      if (msg.type === "GET_DRAFT_MODE") return { ok: true, mode: "inherit" };
      if (msg.type === "SET_DRAFT_MODE") return { ok: true, mode: msg.mode };
      return { ok: true };
    },
  });
  const textOf = (node) => [node.textContent || "", ...(node.children || []).map(textOf)].join(" ");

  // 1. Draft /app view renders preset segmented buttons and sends SET_DRAFT_MODE.
  assert.match(textOf(p.byId.get("active-conv-body")), /New Conversation \(Draft\)/);
  const draftReviewBtn = findByClass(p.byId.get("active-conv-body"), "seg-btn").find((b) => b.textContent === "Review");
  assert.ok(draftReviewBtn);
  await draftReviewBtn.dispatch("click");
  assert.equal(p.sentMessages.at(-1).type, "SET_DRAFT_MODE");
  assert.equal(p.sentMessages.at(-1).mode, "review");

  // 2. Policy scope filter narrows tools to 7 connector tools.
  await p.byId.get("scope-btn-connector").dispatch("click");
  assert.equal(findByClass(p.byId.get("tiers-container"), "tool-item").length, 7);
  await p.byId.get("scope-btn-all").dispatch("click");
  assert.equal(findByClass(p.byId.get("tiers-container"), "tool-item").length, 74);

  // 3. Console tab displays paired snapshot with pending approval and active call.
  p.emitStorageChange({
    consoleAuth: { newValue: { baseURL: "https://graft.example.com", token: "gplg1_tok" } },
    consoleSnapshot: {
      newValue: {
        agents: [{ id: "agt_1", name: "win-dev", status: "online", os: "windows", sandbox_tier: "unsandboxed_trusted" }],
        active_calls: [{ call_id: "call_1", agent_id: "agt_1", tool: "run_tests", risk_tier: "C" }],
        pending_approvals: [{ approval_id: "apr_1", agent_id: "agt_1", tool: "github_merge_pr", risk_tier: "C" }],
      },
    },
    syncedPluginTools: { newValue: { ext_gdrive_drive_ls: { name: "ext_gdrive_drive_ls", plugin: "gdrive", riskTier: "A" } } },
  });
  assert.equal(p.byId.get("console-paired-view").hidden, false);
  assert.equal(p.byId.get("console-approvals-list").children.length, 1);
  assert.equal(p.byId.get("console-calls-list").children.length, 1);
  assert.equal(p.byId.get("console-agents-list").children.length, 1);

  // 4. Settings policy import validates and persists settings.
  p.byId.get("import-policy-input").value = JSON.stringify({
    schemaVersion: 2,
    settings: { defaultMode: "ask", allowAppWideAlways: true },
  });
  await p.byId.get("btn-import-policy").dispatch("click");
  await p.flush();
  assert.equal(p.storageData.settings.defaultMode, "ask");
  assert.equal(p.storageData.settings.allowAppWideAlways, true);
});
