import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";
import { DEFAULT_COMPUTED_STYLE, makeElement as makeEl, attachShadow } from "./helpers/mock-dom.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const extDir = path.resolve(__dirname, "..");

function readExt(rel) {
  return fs.readFileSync(path.join(extDir, rel), "utf8");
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
    getComputedStyle: (el) => (el && el._style) || DEFAULT_COMPUTED_STYLE,
    setTimeout: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimeout: () => {},
  };
  const windowListeners = new Map();
  sandbox.window = {
    addEventListener: (type, fn) => {
      const list = windowListeners.get(type) || [];
      list.push(fn);
      windowListeners.set(type, list);
    },
    dispatchEvent: (ev) => {
      dispatchedEvents.push(ev.type);
      for (const fn of windowListeners.get(ev.type) || []) fn(ev);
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
    dispatchWindowEvent: (type) => {
      sandbox.window.dispatchEvent(new sandbox.CustomEvent(type));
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
  const skipD = makeDialog("Allow graft to call ssh_run_task?", [{ label: "Deny" }, { label: "Allow once" }]);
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

test("zero font-size blocks appName spoofing and cyclic slot.assignedNodes terminates safely", async () => {
  const h = await createContentHarness({
    settings: { enabled: true, defaultMode: "auto", clickDelayMs: 0 },
  });

  // 1. Zero font-size text cannot spoof appName ("graft").
  const dialogFont0 = makeEl("div", { attrs: { role: "dialog" } });
  const sneaky = makeEl("span", {
    style: { display: "inline", visibility: "visible", opacity: "1", pointerEvents: "auto", fontSize: "0px" },
  });
  sneaky.append("graft");
  dialogFont0.append("Allow OtherApp to call read_file via ", sneaky);
  dialogFont0.append(makeEl("button").append("Deny"));
  dialogFont0.append(makeEl("button").append("Allow once"));
  h.docEl.append(dialogFont0);
  let diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidates[0].action, "ignore");
  assert.equal(diag.candidates[0].reason, "not_graft_prompt");
  h.docEl.replaceChildren();

  // 2. Malformed cyclic slot.assignedNodes must not recurse infinitely.
  const dialogCycle = makeEl("div", { attrs: { role: "dialog" } });
  const slotEl = makeEl("slot");
  slotEl.assignedNodes = () => [dialogCycle];
  dialogCycle.append("Allow graft to call read_file? ", slotEl);
  dialogCycle.append(makeEl("button").append("Deny"));
  dialogCycle.append(makeEl("button").append("Allow once"));
  h.docEl.append(dialogCycle);
  diag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(diag.candidates[0].action, "approve");
});

test("RFC-0036 NEG-EXT-01/03/04/05: .card-actions inline card, sibling isolation, inline <code> app badge, routechange TOCTOU, and repaint double-click cooldown", async () => {
  const h = await createContentHarness(
    {
      settings: { enabled: true, defaultMode: "auto", clickDelayMs: 50 },
      conversations: { rev_gem_1: { cid: "rev_gem_1", mode: "review", watched: false } },
    },
    "/app",
  );

  // 1. Draft /app status reports isDraft=true and attached=true.
  const draftStatus = await h.sendMessage({ type: "GET_TAB_STATUS" });
  assert.equal(draftStatus.isDraft, true);
  assert.equal(draftStatus.attached, true);

  // 2. NEG-EXT-01 + NEG-EXT-05: Angular Material .card-actions inline card with inline <code>graft</code> + list_agents.
  const stream = makeEl("div");
  const cardA = makeEl("section");
  const headerA = makeEl("div");
  const codeBadge = makeEl("code");
  codeBadge.append("graft");
  headerA.append("Allow ", codeBadge, " to call list_agents?");
  const actionsA = makeEl("div");
  const cancelA = makeEl("button").append("Cancel");
  const allowOnceA = makeEl("button").append("Allow once");
  const alwaysA = makeEl("button").append("Always allow");
  actionsA.append(cancelA, allowOnceA, alwaysA);
  cardA.append(headerA, actionsA);

  // Sibling Tier-C card in the same chat stream must NOT be merged into cardA.
  const cardB = makeEl("section");
  const headerB = makeEl("div").append("Allow graft to call github_merge_pr?");
  const actionsB = makeEl("div");
  const cancelB = makeEl("button").append("Cancel");
  const allowB = makeEl("button").append("Allow once");
  actionsB.append(cancelB, allowB);
  cardB.append(headerB, actionsB);

  stream.append(cardA, cardB);
  h.docEl.append(stream);

  await h.sendMessage({ type: "RESCAN_NOW" });
  h.flushTimers();
  assert.equal(alwaysA._clicked, 1, "must walk past .card-actions to cardA and click Always allow");
  assert.equal(allowB._clicked, 0, "sibling Tier-C cardB must remain unclicked");

  // 3. NEG-EXT-04: Angular re-render replacing button node inside 1500ms cooldown must NOT double-click.
  const repAlways = makeEl("button").append("Always allow");
  actionsA.replaceChildren(cancelA, allowOnceA, repAlways);
  await h.sendMessage({ type: "KEEPALIVE_WAKEUP" });
  h.flushTimers();
  assert.equal(repAlways._clicked, 0, "repaint cooldown must suppress duplicate click on replaced button");

  // 4. <pre><code>graft</code></pre> must still be blocked from spoofing appName.
  h.docEl.replaceChildren();
  const spoofDialog = makeEl("div", { attrs: { role: "dialog" } });
  const preBlock = makeEl("pre");
  const preCode = makeEl("code").append("graft");
  preBlock.append(preCode);
  spoofDialog.append("Allow OtherApp to call read_file ", preBlock, makeEl("button").append("Deny"), makeEl("button").append("Allow once"));
  h.docEl.append(spoofDialog);
  const spoofDiag = await h.sendMessage({ type: "GET_DIAGNOSTIC" });
  assert.equal(spoofDiag.candidates[0].reason, "not_graft_prompt");

  // 5. NEG-EXT-03: routechange event into Review Gem cancels pending click.
  h.docEl.replaceChildren();
  const pendingCard = makeDialog("Allow graft to call read_file?", [{ label: "Deny" }, { label: "Allow once", key: "once" }]);
  h.docEl.append(pendingCard.dialog);
  await h.sendMessage({ type: "RESCAN_NOW" });
  h.location.pathname = "/gem/graft-dev/rev_gem_1";
  h.dispatchWindowEvent("web-antigravity:routechange");
  h.flushTimers();
  assert.equal(pendingCard.refs.once._clicked, 0, "routechange to Review Gem must cancel pending click");
});
