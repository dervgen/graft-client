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

function makeEl(tagName, opts = {}) {
  const attrs = new Map(Object.entries(opts.attrs || {}));
  const style = opts.style || { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" };
  const el = {
    nodeType: 1,
    tagName: tagName.toUpperCase(),
    childNodes: [],
    parentElement: null,
    isConnected: opts.isConnected !== false,
    disabled: opts.disabled === true,
    isContentEditable: opts.isContentEditable === true,
    shadowRoot: null,
    _rootNode: null,
    value: opts.value || "",
    _style: style,
    _rect: opts.rect || { width: 120, height: 32 },
    _clicked: 0,
    _onClick: opts.onClick || null,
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
        if (s === "*") return true;
        if (s === '[role="dialog"]') return attrs.get("role") === "dialog";
        if (s === '[role="alertdialog"]') return attrs.get("role") === "alertdialog";
        if (s === '[role="button"]') return attrs.get("role") === "button";
        if (s === '[role="main"]') return attrs.get("role") === "main";
        if (s === "mat-dialog-container") return el.tagName === "MAT-DIALOG-CONTAINER";
        if (s === "dialog[open]") return el.tagName === "DIALOG" && attrs.has("open");
        if (s === "button") return el.tagName === "BUTTON";
        if (s === 'input[type="button"]') return el.tagName === "INPUT" && attrs.get("type") === "button";
        if (s === 'input[type="submit"]') return el.tagName === "INPUT" && attrs.get("type") === "submit";
        if (s === 'input[type="text"]') return el.tagName === "INPUT" && attrs.get("type") === "text";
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
      return el;
    },
    replaceChildren(...children) {
      el.childNodes = [];
      el.append(...children);
    },
    click() {
      el._clicked += 1;
      if (el._onClick) el._onClick();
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

function makeDialog(text, buttonSpecs, opts = {}) {
  const dialog = makeEl("div", { attrs: { role: opts.role || "dialog" } });
  const body = makeEl("div");
  body.append(text);
  dialog.append(body);
  const refs = {};
  for (const spec of buttonSpecs) {
    const btn = makeEl(spec.tag || "button", {
      attrs: spec.attrs,
      disabled: spec.disabled,
      value: spec.value,
      onClick: spec.onClick,
      rect: spec.rect,
      style: spec.style,
    });
    if (spec.label) btn.append(spec.label);
    dialog.append(btn);
    refs[spec.key || spec.label] = btn;
  }
  return { dialog, body, refs };
}

async function createContentHarness(initialStorage, pathname = "/app/conv_main") {
  const storageListeners = [];
  const messageListeners = [];
  const sentMessages = [];
  const dispatchedEvents = [];
  const timers = [];
  const docEl = makeEl("html");
  const document = {
    title: "Harness Chat - Google Gemini",
    documentElement: docEl,
    hidden: false,
    querySelectorAll: (sel) => docEl.querySelectorAll(sel),
    addEventListener: () => {},
  };
  const location = { origin: "https://gemini.google.com", pathname };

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
        get: async () => structuredClone(initialStorage),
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
      observe() {}
      disconnect() {}
    },
    getComputedStyle: (el) => (el && el._style) || { display: "block", visibility: "visible", opacity: "1", pointerEvents: "auto" },
    setTimeout: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimeout: () => {},
  };
  sandbox.window = {
    addEventListener: () => {},
    dispatchEvent: (ev) => dispatchedEvents.push(ev.type),
  };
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
  await new Promise((r) => setImmediate(r));
  while (timers.length > 0) timers.shift()();

  const sendMessage = (msg, sender = { id: "ext-test-id" }) =>
    new Promise((resolve) => {
      let handled = false;
      for (const fn of messageListeners) {
        const ret = fn(msg, sender, (res) => {
          handled = true;
          resolve(res);
        });
        if (ret === true) handled = true;
      }
      if (!handled) resolve(undefined);
    });

  return {
    docEl,
    location,
    sentMessages,
    dispatchedEvents,
    timers,
    emitStorageChange: (changes) => {
      for (const fn of storageListeners) fn(changes, "local");
    },
    sendMessage,
    flushTimers: () => {
      const batch = timers.splice(0, timers.length);
      for (const fn of batch) fn();
    },
    outcomes: () => sentMessages.filter((m) => m.type === "RECORD_OUTCOME"),
  };
}

test("Dry-Run logs dryRunHits without clicking, dedupes per epoch, and re-logs after policy change", async () => {
  const h = await createContentHarness({
    settings: { enabled: true, dryRun: true, defaultMode: "auto", clickDelayMs: 0 },
  });
  const { dialog, refs } = makeDialog("Allow graft to call read_file?", [
    { label: "Deny" },
    { label: "Allow once", key: "once" },
  ]);
  h.docEl.append(dialog);

  await h.sendMessage({ type: "RESCAN_NOW" });
  await h.sendMessage({ type: "RESCAN_NOW" });
  h.flushTimers();
  assert.equal(refs.once._clicked, 0);
  assert.equal(h.outcomes().length, 1);
  assert.equal(h.outcomes()[0].statField, "dryRunHits");

  h.emitStorageChange({ settings: { newValue: { enabled: true, dryRun: true, defaultMode: "ask", clickDelayMs: 0 } } });
  await h.sendMessage({ type: "RESCAN_NOW" });
  assert.equal(h.outcomes().length, 2);
  assert.equal(refs.once._clicked, 0);
});

test("actedButtons/pendingButtons prevent double-click and click() throw rolls back actedButtons", async () => {
  let shouldThrow = true;
  const h = await createContentHarness({
    settings: { enabled: true, defaultMode: "auto", clickDelayMs: 100 },
  });
  const { dialog, refs } = makeDialog("Allow graft to call read_file?", [
    { label: "Deny" },
    {
      label: "Allow once",
      key: "once",
      onClick: () => {
        if (shouldThrow) throw new Error("synthetic click error");
      },
    },
  ]);
  h.docEl.append(dialog);

  await h.sendMessage({ type: "RESCAN_NOW" });
  await h.sendMessage({ type: "RESCAN_NOW" });
  assert.equal(h.timers.length, 1, "pendingButtons must prevent duplicate scheduling");

  h.flushTimers();
  assert.equal(refs.once._clicked, 1);
  assert.equal(h.outcomes().length, 0, "failed click must not record approved");

  shouldThrow = false;
  await h.sendMessage({ type: "RESCAN_NOW" });
  h.flushTimers();
  assert.equal(refs.once._clicked, 2, "failed click must release actedButtons for retry");
  assert.equal(h.outcomes().length, 1);

  await h.sendMessage({ type: "RESCAN_NOW" });
  h.flushTimers();
  assert.equal(refs.once._clicked, 2, "succeeded click must never double-click");
});

test("TOCTOU guards abort click when text escalates, button disables/hides/detaches/replaces, or policy pauses", async () => {
  const cases = [
    {
      name: "text escalates to github_merge_pr",
      mutate: ({ body }) => body.replaceChildren("Allow graft to call github_merge_pr?"),
    },
    {
      name: "button becomes disabled",
      mutate: ({ refs }) => { refs.once.disabled = true; },
    },
    {
      name: "button hidden via opacity 0",
      mutate: ({ refs }) => { refs.once._style = { display: "block", visibility: "visible", opacity: "0", pointerEvents: "auto" }; },
    },
    {
      name: "button disconnected",
      mutate: ({ refs }) => { refs.once.isConnected = false; },
    },
    {
      name: "button replaced with new node",
      mutate: ({ dialog, refs }) => {
        const idx = dialog.childNodes.indexOf(refs.once);
        const replacement = makeEl("button");
        replacement.append("Allow once");
        replacement.parentElement = dialog;
        dialog.childNodes[idx] = replacement;
        refs.replacement = replacement;
      },
    },
    {
      name: "global enabled switched false",
      mutate: (_d, h) => h.emitStorageChange({ settings: { newValue: { enabled: false, defaultMode: "auto" } } }),
    },
    {
      name: "dryRun switched true",
      mutate: (_d, h) => h.emitStorageChange({ settings: { newValue: { enabled: true, dryRun: true, defaultMode: "auto" } } }),
    },
  ];

  for (const tc of cases) {
    const h = await createContentHarness({
      settings: { enabled: true, defaultMode: "auto", clickDelayMs: 50 },
    });
    const d = makeDialog("Allow graft to call read_file?", [
      { label: "Deny" },
      { label: "Allow once", key: "once" },
    ]);
    h.docEl.append(d.dialog);
    await h.sendMessage({ type: "RESCAN_NOW" });
    tc.mutate(d, h);
    h.flushTimers();
    assert.equal(d.refs.once._clicked, 0, tc.name);
    if (d.refs.replacement) assert.equal(d.refs.replacement._clicked, 0, tc.name);
  }
});

test("inline cards enforce ancestor/main/text limits, exclude code/hidden DOM, and pierce deep (>12) shadow dialogs", async () => {
  const h = await createContentHarness({
    settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 },
  });

  // 1. Inside <main> stops inline card walk without finding sibling Deny.
  const main = makeEl("main");
  const outerDeny = makeEl("button").append("Deny");
  const wrap = makeEl("div");
  wrap.append("Allow graft to call read_file?");
  const allowInMain = makeEl("button").append("Allow once");
  wrap.append(allowInMain);
  main.append(outerDeny, wrap);
  h.docEl.append(main);
  let diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidateCount, 0);
  h.docEl.replaceChildren();

  // 2. Hidden button (pointerEvents:none / aria-hidden) and button inside <pre> are excluded.
  const dHidden = makeDialog("Allow graft to call read_file?", [
    { label: "Deny" },
    { label: "Allow once", key: "once", style: { display: "block", visibility: "visible", opacity: "1", pointerEvents: "none" } },
  ]);
  const pre = makeEl("pre");
  pre.append(makeEl("button").append("Allow once"));
  dHidden.dialog.append(pre);
  h.docEl.append(dHidden.dialog);
  diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidates[0].action, "ignore");
  assert.equal(diag.candidates[0].reason, "no_allow_button");
  h.docEl.replaceChildren();

  // 3. Inline card nested 7 levels deep (within MAX_CARD_ANCESTOR_STEPS=8) is still detected.
  const cardRoot = makeEl("section");
  cardRoot.append("Allow graft to call read_file?");
  cardRoot.append(makeEl("button").append("Deny"));
  let cur = cardRoot;
  for (let i = 0; i < 6; i += 1) {
    const next = makeEl("div");
    cur.append(next);
    cur = next;
  }
  const deepAllow = makeEl("button").append("Allow once");
  cur.append(deepAllow);
  h.docEl.append(cardRoot);
  diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidateCount, 1);
  assert.equal(diag.candidates[0].action, "approve");
  h.docEl.replaceChildren();

  // 4. Deep (>12 levels) button inside explicit dialog shadow root still resolves as explicit dialog.
  const explicit = makeEl("div", { attrs: { role: "dialog" } });
  const shHost = makeEl("deep-host");
  let inner = makeEl("div");
  const shRootTop = inner;
  for (let i = 0; i < 15; i += 1) {
    const next = makeEl("div");
    inner.append(next);
    inner = next;
  }
  const shDeny = makeEl("button").append("Deny");
  const shAllow = makeEl("button").append("Allow once");
  inner.append("Allow graft to call read_file?", shDeny, shAllow);
  attachShadow(shHost, [shRootTop]);
  explicit.append(shHost);
  h.docEl.append(explicit);
  diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidateCount, 1);
  assert.equal(diag.candidates[0].isExplicitDialog, true);
  assert.equal(diag.candidates[0].action, "approve");
});

test("diagnostics cap at 8 with blockedTool, skip dedupe tracks blockedTool, wakeup respects active state, and foreign sender rejected", async () => {
  const h = await createContentHarness({
    settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 },
  });

  // Foreign sender rejected.
  assert.equal(await h.sendMessage({ type: "GET_TAB_STATUS" }, { id: "evil-ext" }), undefined);

  // Wakeup dispatches event when active.
  const wakeActive = await h.sendMessage({ type: "KEEPALIVE_WAKEUP" });
  assert.equal(wakeActive.ok, true);
  assert.equal(h.dispatchedEvents.includes("web-antigravity:wakeup"), true);

  // Add 10 dialogs to verify diagnostic cap = 8 and blockedTool populated.
  for (let i = 0; i < 10; i += 1) {
    const { dialog } = makeDialog(`Allow graft to call github_merge_pr #${i}?`, [
      { label: "Deny" },
      { label: "Allow once" },
    ]);
    h.docEl.append(dialog);
  }
  const diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidateCount, 10);
  assert.equal(diag.candidates.length, 8);
  assert.equal(diag.candidates[0].blockedTool, "github_merge_pr");

  // Skip dedupe re-reports when blockedTool changes on same container.
  h.docEl.replaceChildren();
  const skipD = makeDialog("Allow graft to call ssh_exec?", [{ label: "Deny" }, { label: "Allow once" }]);
  h.docEl.append(skipD.dialog);
  await h.sendMessage({ type: "RESCAN_NOW" });
  await h.sendMessage({ type: "RESCAN_NOW" });
  assert.equal(h.outcomes().length, 1);
  skipD.body.replaceChildren("Allow graft to call github_merge_pr?");
  await h.sendMessage({ type: "RESCAN_NOW" });
  assert.equal(h.outcomes().length, 2);
  assert.equal(h.outcomes()[1].logEntry.blockedTool, "github_merge_pr");

  // Wakeup does not dispatch event when paused.
  h.dispatchedEvents.length = 0;
  h.emitStorageChange({ settings: { newValue: { enabled: false, defaultMode: "auto" } } });
  await h.sendMessage({ type: "KEEPALIVE_WAKEUP" });
  assert.equal(h.dispatchedEvents.length, 0);
});

test("inline card aborts above 2500 chars and filters aria-hidden, inert, and display:none ancestors", async () => {
  const h = await createContentHarness({
    settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 },
  });

  // 1. Oversized inline card text (> 2500 chars) is ignored safely.
  const hugeCard = makeEl("section");
  hugeCard.append("Allow graft to call read_file? " + "x".repeat(2600));
  hugeCard.append(makeEl("button").append("Deny"));
  hugeCard.append(makeEl("button").append("Allow once"));
  h.docEl.append(hugeCard);
  let diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidateCount, 0);
  h.docEl.replaceChildren();

  // 2. Hidden ancestors (aria-hidden, inert, display:none) suppress candidate dialogs.
  for (const wrapper of [
    makeEl("div", { attrs: { "aria-hidden": "true" } }),
    makeEl("div", { attrs: { inert: "" } }),
    makeEl("div", { style: { display: "none", visibility: "visible", opacity: "1", pointerEvents: "auto" } }),
  ]) {
    const { dialog } = makeDialog("Allow graft to call read_file?", [{ label: "Deny" }, { label: "Allow once" }]);
    wrapper.append(dialog);
    h.docEl.append(wrapper);
    diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
    assert.equal(diag.candidateCount, 0);
    h.docEl.replaceChildren();
  }
});
