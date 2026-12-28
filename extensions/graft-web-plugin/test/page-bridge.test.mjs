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

function createBridgeHarness({ active = true, nativelyHidden = true, withLocks = true } = {}) {
  let isActive = active;
  let hiddenVal = nativelyHidden;
  let attrObserverCb = null;
  let nativeRafSeq = 1;
  const nativeRafCallbacks = new Map();
  const canceledNativeRaf = [];
  const docListeners = new Map();
  const winListeners = new Map();
  const microtasks = [];
  const timeouts = [];
  let lockRequests = 0;
  let lockReleased = 0;

  const docEl = {
    getAttribute: (name) => (name === "data-web-antigravity-active" && isActive ? "1" : null),
  };

  const DocumentProto = {};
  Object.defineProperty(DocumentProto, "hidden", { configurable: true, get: () => hiddenVal });
  Object.defineProperty(DocumentProto, "visibilityState", { configurable: true, get: () => (hiddenVal ? "hidden" : "visible") });
  Object.defineProperty(DocumentProto, "webkitHidden", { configurable: true, get: () => hiddenVal });
  Object.defineProperty(DocumentProto, "webkitVisibilityState", { configurable: true, get: () => (hiddenVal ? "hidden" : "visible") });

  const document = Object.create(DocumentProto);
  document.documentElement = docEl;
  document.addEventListener = (type, fn) => {
    const list = docListeners.get(type) || [];
    list.push(fn);
    docListeners.set(type, list);
  };

  class NativeIO {
    constructor(cb) {
      this._cb = cb;
      this.root = null;
      this.rootMargin = "0px";
      this.thresholds = [0];
      this.disconnected = false;
    }
    observe() {}
    unobserve() {}
    disconnect() {
      this.disconnected = true;
    }
    takeRecords() {
      return [];
    }
  }

  const navigator = withLocks
    ? {
        locks: {
          request: async (_name, _opts, fn) => {
            lockRequests += 1;
            try {
              return await fn();
            } finally {
              lockReleased += 1;
            }
          },
        },
      }
    : {};

  const windowObj = {
    innerWidth: 1280,
    innerHeight: 800,
    dispatchedEvents: [],
    requestAnimationFrame: (cb) => {
      const id = nativeRafSeq++;
      nativeRafCallbacks.set(id, cb);
      return id;
    },
    cancelAnimationFrame: (id) => {
      canceledNativeRaf.push(id);
      nativeRafCallbacks.delete(id);
    },
    setTimeout: (fn, delay) => {
      const entry = { id: timeouts.length + 1, fn, delay, cleared: false };
      timeouts.push(entry);
      return entry.id;
    },
    addEventListener: (type, fn) => {
      const list = winListeners.get(type) || [];
      list.push(fn);
      winListeners.set(type, list);
    },
    dispatchEvent: (ev) => {
      windowObj.dispatchedEvents.push(ev);
    },
  };

  const sandbox = {
    console: { warn: () => {}, log: () => {} },
    Document: { prototype: DocumentProto },
    document,
    window: windowObj,
    location: { pathname: "/app/test" },
    history: {
      pushState: (_state, _title, url) => {
        sandbox.location.pathname = String(url);
      },
      replaceState: (_state, _title, url) => {
        sandbox.location.pathname = String(url);
      },
    },
    CustomEvent: class {
      constructor(type, init) {
        this.type = type;
        this.detail = init && init.detail;
      }
    },
    performance: { now: () => 100 },
    DOMRectReadOnly: class {
      constructor(x, y, w, h) {
        this.x = x;
        this.y = y;
        this.width = w;
        this.height = h;
      }
    },
    MutationObserver: class {
      constructor(cb) {
        attrObserverCb = cb;
      }
      observe() {}
    },
    IntersectionObserver: NativeIO,
    navigator,
    queueMicrotask: (fn) => microtasks.push(fn),
    setTimeout: windowObj.setTimeout,
    clearTimeout: (id) => {
      const entry = timeouts.find((t) => t.id === id);
      if (entry) entry.cleared = true;
    },
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(readExt("content/page-bridge.js"), ctx, { filename: "content/page-bridge.js" });

  return {
    document,
    windowObj,
    sandbox,
    microtasks,
    timeouts,
    nativeRafCallbacks,
    canceledNativeRaf,
    setActive: (v) => {
      isActive = v;
      if (attrObserverCb) attrObserverCb();
    },
    setHidden: (v) => {
      hiddenVal = v;
    },
    dispatchDoc: (type) => {
      let stopped = false;
      const ev = { stopImmediatePropagation: () => { stopped = true; } };
      for (const fn of docListeners.get(type) || []) fn(ev);
      return stopped;
    },
    dispatchWin: (type) => {
      for (const fn of winListeners.get(type) || []) fn({});
    },
    drainMicrotasks: () => {
      while (microtasks.length > 0) microtasks.shift()();
    },
    getLockStats: () => ({ lockRequests, lockReleased, held: sandbox.__webAntigravityPageBridge.isLockHeld() }),
  };
}

test("page-bridge spoofs visibility only while active and suppresses hidden visibilitychange", () => {
  const b = createBridgeHarness({ active: true, nativelyHidden: true });
  assert.equal(b.document.hidden, false);
  assert.equal(b.document.visibilityState, "visible");
  assert.equal(b.document.webkitHidden, false);
  assert.equal(b.document.webkitVisibilityState, "visible");
  assert.equal(b.dispatchDoc("visibilitychange"), true);
  assert.equal(b.dispatchDoc("webkitvisibilitychange"), true);

  // Turning active off restores native values and stops suppressing events.
  b.setActive(false);
  assert.equal(b.document.hidden, true);
  assert.equal(b.document.visibilityState, "hidden");
  assert.equal(b.document.webkitHidden, true);
  assert.equal(b.document.webkitVisibilityState, "hidden");
  assert.equal(b.dispatchDoc("visibilitychange"), false);

  // Active while natively visible does not suppress events.
  b.setActive(true);
  b.setHidden(false);
  assert.equal(b.dispatchDoc("visibilitychange"), false);
});

test("page-bridge backs off rAF chain after MAX_FAST_RAF_CHAIN and cancels fallback timer on native tick", () => {
  const b = createBridgeHarness({ active: true, nativelyHidden: true });
  let count = 0;
  const loop = () => {
    count += 1;
    if (count < 10) b.windowObj.requestAnimationFrame(loop);
  };
  b.windowObj.requestAnimationFrame(loop);
  b.drainMicrotasks();
  assert.equal(count, 6, "6 fast microtask hops then backoff to timer");
  const backoff = b.timeouts.find((t) => !t.cleared && t.delay === 200);
  assert.ok(backoff, "expected 200ms backoff timer after MAX_FAST_RAF_CHAIN");

  // Native rAF winning the race clears pending fallback timer.
  const b2 = createBridgeHarness({ active: true, nativelyHidden: false });
  let fired = 0;
  b2.windowObj.requestAnimationFrame(() => { fired += 1; });
  assert.equal(b2.timeouts.length, 1);
  assert.equal(b2.timeouts[0].delay, 40);
  const [nativeCb] = b2.nativeRafCallbacks.values();
  nativeCb(123);
  assert.equal(fired, 1);
  assert.equal(b2.timeouts[0].cleared, true);
});

test("page-bridge manages IntersectionObserver disconnect cleanup and Web Lock lifecycle", async () => {
  const b = createBridgeHarness({ active: true, nativelyHidden: true, withLocks: true });
  await new Promise((r) => setImmediate(r));
  assert.equal(b.getLockStats().lockRequests, 1);
  assert.equal(b.getLockStats().held, true);

  let seen = 0;
  const io = new b.sandbox.IntersectionObserver((entries) => { seen += entries.length; });
  const target = { isConnected: true, getBoundingClientRect: () => ({ width: 10, height: 10 }) };
  io.observe(target);
  io.disconnect();
  b.drainMicrotasks();
  b.sandbox.__webAntigravityPageBridge.pulse();
  assert.equal(seen, 0, "disconnected observer must never receive synthetic callbacks");

  b.setActive(false);
  await new Promise((r) => setImmediate(r));
  assert.equal(b.getLockStats().lockReleased, 1);
  assert.equal(b.getLockStats().held, false);

  b.setActive(true);
  await new Promise((r) => setImmediate(r));
  assert.equal(b.getLockStats().lockRequests, 2);
  b.dispatchWin("pagehide");
  await new Promise((r) => setImmediate(r));
  assert.equal(b.getLockStats().lockReleased, 2);
});

test("page-bridge emits web-antigravity:routechange on history.pushState/replaceState pathname transitions", () => {
  const b = createBridgeHarness({ active: true, nativelyHidden: false });
  b.sandbox.history.pushState({}, "", "/app/chat_new_1");
  b.sandbox.history.pushState({}, "", "/app/chat_new_1"); // duplicate pathname must not re-fire
  b.sandbox.history.replaceState({}, "", "/gem/my-gem/chat_new_2");
  const routeEvents = b.windowObj.dispatchedEvents.filter((e) => e.type === "web-antigravity:routechange");
  assert.equal(routeEvents.length, 2);
  assert.equal(routeEvents[0].detail.pathname, "/app/chat_new_1");
  assert.equal(routeEvents[1].detail.pathname, "/gem/my-gem/chat_new_2");
});
