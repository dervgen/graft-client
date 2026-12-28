(() => {
  "use strict";

  const BRIDGE_KEY = "__webAntigravityPageBridge";
  if (globalThis[BRIDGE_KEY]) {
    return;
  }

  // Strictly visibility / requestAnimationFrame / IntersectionObserver / Web Lock keepalive
  // plus lightweight SPA history route-change notification.
  // Intentionally zero fetch / XMLHttpRequest interception (no RPC hooks).
  const ACTIVE_ATTR = "data-web-antigravity-active";
  const WAKEUP_EVENT = "web-antigravity:wakeup";
  const ROUTE_CHANGE_EVENT = "web-antigravity:routechange";

  const nativeHiddenDesc = Object.getOwnPropertyDescriptor(Document.prototype, "hidden");
  const nativeVisDesc = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState");
  const nativeWebkitHiddenDesc = Object.getOwnPropertyDescriptor(Document.prototype, "webkitHidden");
  const nativeWebkitVisDesc = Object.getOwnPropertyDescriptor(Document.prototype, "webkitVisibilityState");

  const nativeRaf = typeof window.requestAnimationFrame === "function"
    ? window.requestAnimationFrame.bind(window)
    : null;
  const nativeCancelRaf = typeof window.cancelAnimationFrame === "function"
    ? window.cancelAnimationFrame.bind(window)
    : null;
  const NativeIntersectionObserver = globalThis.IntersectionObserver;

  const pendingRaf = new Map();
  let rafSeq = 0;
  let fallbackRafTimerId = null;
  let microtaskRafScheduled = false;
  let inSyntheticRafFlush = false;
  let cancelledInBatch = null;
  let rafChainDepth = 0;
  const MAX_FAST_RAF_CHAIN = 6;

  const activeIOInstances = new Set();
  let keepaliveLockHeld = false;
  let releaseKeepaliveLock = null;
  let attrObserver = null;

  function isEmulationActive() {
    const root = document.documentElement;
    return Boolean(root && root.getAttribute(ACTIVE_ATTR) === "1");
  }

  function isNativelyHidden() {
    try {
      if (nativeHiddenDesc && typeof nativeHiddenDesc.get === "function") {
        return Boolean(nativeHiddenDesc.get.call(document));
      }
      if (nativeVisDesc && typeof nativeVisDesc.get === "function") {
        return nativeVisDesc.get.call(document) === "hidden";
      }
    } catch (_err) {
      return false;
    }
    return false;
  }

  function defineVisibilityGetter(prop, nativeDesc, activeValue) {
    if (!nativeDesc || typeof nativeDesc.get !== "function") return;
    try {
      Object.defineProperty(Document.prototype, prop, {
        configurable: true,
        enumerable: Boolean(nativeDesc.enumerable),
        get() {
          if (this === document && isEmulationActive()) {
            return activeValue;
          }
          return nativeDesc.get.call(this);
        },
      });
    } catch (_err) {
      // Skip if host environment locked the descriptor.
    }
  }

  // 1. Controlled visibility emulation (only while ACTIVE_ATTR === "1").
  defineVisibilityGetter("hidden", nativeHiddenDesc, false);
  defineVisibilityGetter("visibilityState", nativeVisDesc, "visible");
  defineVisibilityGetter("webkitHidden", nativeWebkitHiddenDesc, false);
  defineVisibilityGetter("webkitVisibilityState", nativeWebkitVisDesc, "visible");

  function suppressHiddenVisibilityEvent(event) {
    if (isEmulationActive() && isNativelyHidden()) {
      event.stopImmediatePropagation();
    }
  }

  document.addEventListener("visibilitychange", suppressHiddenVisibilityEvent, true);
  document.addEventListener("webkitvisibilitychange", suppressHiddenVisibilityEvent, true);

  // 2. Stalled requestAnimationFrame fallback for throttled background tabs.
  function flushStalledRaf() {
    microtaskRafScheduled = false;
    if (fallbackRafTimerId !== null) {
      clearTimeout(fallbackRafTimerId);
      fallbackRafTimerId = null;
    }
    if (!isEmulationActive() || pendingRaf.size === 0 || !nativeCancelRaf) {
      return;
    }
    const batch = Array.from(pendingRaf.entries());
    pendingRaf.clear();
    const cancelled = new Set();
    cancelledInBatch = cancelled;
    const now = performance.now();
    inSyntheticRafFlush = true;
    try {
      for (const [id, entry] of batch) {
        if (cancelled.has(id)) {
          continue;
        }
        nativeCancelRaf(entry.nativeId);
        try {
          entry.callback(now);
        } catch (err) {
          setTimeout(() => {
            throw err;
          }, 0);
        }
      }
    } finally {
      inSyntheticRafFlush = false;
      cancelledInBatch = null;
      if (pendingRaf.size === 0) {
        rafChainDepth = 0;
      }
    }
  }

  function scheduleStalledRafFallback() {
    if (!isEmulationActive() || pendingRaf.size === 0) return;
    if (inSyntheticRafFlush) {
      rafChainDepth += 1;
    } else if (!microtaskRafScheduled && fallbackRafTimerId === null) {
      rafChainDepth = 0;
    }

    if (isNativelyHidden() && rafChainDepth < MAX_FAST_RAF_CHAIN) {
      if (!microtaskRafScheduled) {
        microtaskRafScheduled = true;
        queueMicrotask(flushStalledRaf);
      }
      return;
    }

    if (fallbackRafTimerId === null) {
      const delayMs = rafChainDepth < MAX_FAST_RAF_CHAIN ? 40 : 200;
      fallbackRafTimerId = window.setTimeout(flushStalledRaf, delayMs);
    }
  }

  if (nativeRaf && nativeCancelRaf) {
    window.requestAnimationFrame = function patchedRequestAnimationFrame(callback) {
      if (typeof callback !== "function" || !isEmulationActive()) {
        return nativeRaf(callback);
      }
      const id = ++rafSeq;
      const nativeId = nativeRaf((ts) => {
        if (!pendingRaf.delete(id)) return;
        if (pendingRaf.size === 0 && fallbackRafTimerId !== null) {
          clearTimeout(fallbackRafTimerId);
          fallbackRafTimerId = null;
        }
        rafChainDepth = 0;
        callback(ts);
      });
      pendingRaf.set(id, { callback, nativeId });
      scheduleStalledRafFallback();
      return id;
    };

    window.cancelAnimationFrame = function patchedCancelAnimationFrame(id) {
      if (cancelledInBatch && cancelledInBatch.has(id)) {
        return;
      }
      const entry = pendingRaf.get(id);
      if (entry) {
        pendingRaf.delete(id);
        nativeCancelRaf(entry.nativeId);
        if (pendingRaf.size === 0 && fallbackRafTimerId !== null) {
          clearTimeout(fallbackRafTimerId);
          fallbackRafTimerId = null;
        }
        return;
      }
      if (cancelledInBatch) {
        cancelledInBatch.add(id);
        return;
      }
      nativeCancelRaf(id);
    };
  }

  // 3. Background IntersectionObserver flush bridge for unnotified targets.
  if (typeof NativeIntersectionObserver === "function") {
    class PatchedIntersectionObserver {
      constructor(callback, options) {
        if (typeof callback !== "function") {
          throw new TypeError("IntersectionObserver callback must be a function");
        }
        this._callback = callback;
        this._targets = new Set();
        this._notifiedTargets = new WeakSet();
        this._microtaskScheduled = false;
        this._timer = null;
        this._disconnected = false;
        this._native = new NativeIntersectionObserver((entries) => {
          for (const entry of entries) {
            this._notifiedTargets.add(entry.target);
          }
          this._callback(entries, this);
        }, options);
      }

      get root() { return this._native.root; }
      get rootMargin() { return this._native.rootMargin; }
      get thresholds() { return this._native.thresholds; }

      observe(target) {
        this._disconnected = false;
        this._native.observe(target);
        this._targets.add(target);
        activeIOInstances.add(this);
        if (isEmulationActive() && isNativelyHidden()) {
          this._scheduleFallbackFlush();
        }
      }

      unobserve(target) {
        this._native.unobserve(target);
        this._targets.delete(target);
        this._notifiedTargets.delete(target);
        if (this._targets.size === 0) {
          activeIOInstances.delete(this);
        }
      }

      disconnect() {
        this._disconnected = true;
        this._native.disconnect();
        this._targets.clear();
        this._notifiedTargets = new WeakSet();
        if (this._timer !== null) {
          clearTimeout(this._timer);
          this._timer = null;
        }
        activeIOInstances.delete(this);
      }

      takeRecords() {
        return this._native.takeRecords();
      }

      _scheduleFallbackFlush() {
        if (this._disconnected || !isEmulationActive() || !isNativelyHidden()) return;
        if (!this._microtaskScheduled) {
          this._microtaskScheduled = true;
          queueMicrotask(() => {
            this._microtaskScheduled = false;
            if (!this._disconnected) this._flushUnnotified();
          });
        }
        if (this._timer === null) {
          this._timer = window.setTimeout(() => {
            this._timer = null;
            if (!this._disconnected) this._flushUnnotified();
          }, 80);
        }
      }

      _flushUnnotified() {
        if (!isEmulationActive() || !isNativelyHidden() || this._targets.size === 0) return;
        const now = performance.now();
        const rootBounds = new DOMRectReadOnly(0, 0, window.innerWidth || 1280, window.innerHeight || 900);
        const synthetic = [];
        for (const target of this._targets) {
          if (this._notifiedTargets.has(target)) continue;
          if (!target || !target.isConnected || typeof target.getBoundingClientRect !== "function") continue;
          this._notifiedTargets.add(target);
          const rect = target.getBoundingClientRect();
          const isIntersecting = rect.width > 0 && rect.height > 0;
          synthetic.push({
            boundingClientRect: rect,
            intersectionRatio: isIntersecting ? 1 : 0,
            intersectionRect: isIntersecting ? rect : new DOMRectReadOnly(0, 0, 0, 0),
            isIntersecting,
            rootBounds,
            target,
            time: now,
          });
        }
        if (synthetic.length > 0) {
          try {
            this._callback(synthetic, this);
          } catch (err) {
            setTimeout(() => {
              throw err;
            }, 0);
          }
        }
      }
    }

    globalThis.IntersectionObserver = PatchedIntersectionObserver;
  }

  // 4. Shared Web Lock keepalive while active to reduce background tab freezing.
  function syncKeepaliveLock() {
    const shouldHold = isEmulationActive();
    if (shouldHold && !keepaliveLockHeld && navigator.locks && typeof navigator.locks.request === "function") {
      keepaliveLockHeld = true;
      const lockName = `web-antigravity-keepalive:${location.pathname}`;
      navigator.locks
        .request(
          lockName,
          { mode: "shared" },
          () =>
            new Promise((resolve) => {
              releaseKeepaliveLock = () => {
                releaseKeepaliveLock = null;
                keepaliveLockHeld = false;
                resolve();
              };
              if (!isEmulationActive()) {
                releaseKeepaliveLock();
              }
            }),
        )
        .catch(() => {
          keepaliveLockHeld = false;
          releaseKeepaliveLock = null;
        });
    } else if (!shouldHold && keepaliveLockHeld) {
      if (releaseKeepaliveLock) releaseKeepaliveLock();
    }
  }

  function pulseWakeup() {
    syncKeepaliveLock();
    if (!isEmulationActive()) return;
    if (pendingRaf.size > 0) {
      flushStalledRaf();
    }
    for (const io of activeIOInstances) {
      io._flushUnnotified();
    }
  }

  function attachAttrObserver() {
    if (attrObserver || !document.documentElement) return;
    attrObserver = new MutationObserver(() => {
      syncKeepaliveLock();
    });
    attrObserver.observe(document.documentElement, {
      attributes: true,
      attributeFilter: [ACTIVE_ATTR],
    });
    syncKeepaliveLock();
  }

  if (document.documentElement) {
    attachAttrObserver();
  } else {
    document.addEventListener("DOMContentLoaded", attachAttrObserver, { once: true });
  }

  window.addEventListener("pagehide", () => {
    if (releaseKeepaliveLock) releaseKeepaliveLock();
  });
  window.addEventListener(WAKEUP_EVENT, pulseWakeup);

  // 5. Lightweight SPA pushState/replaceState notification (zero network / RPC hooks).
  let lastNotifiedPath = location && typeof location.pathname === "string" ? location.pathname : "";
  function notifyRouteChange() {
    const nextPath = location && typeof location.pathname === "string" ? location.pathname : "";
    if (nextPath === lastNotifiedPath) return;
    lastNotifiedPath = nextPath;
    try {
      window.dispatchEvent(new CustomEvent(ROUTE_CHANGE_EVENT, { detail: { pathname: nextPath } }));
    } catch (_err) {
      // Ignore synthetic dispatch errors in restricted environments.
    }
  }

  if (typeof history !== "undefined" && history) {
    for (const method of ["pushState", "replaceState"]) {
      const orig = typeof history[method] === "function" ? history[method] : null;
      if (!orig) continue;
      try {
        history[method] = function patchedHistoryMethod(...args) {
          const ret = orig.apply(this, args);
          notifyRouteChange();
          return ret;
        };
      } catch (_err) {
        // Ignore locked history properties.
      }
    }
  }
  if (typeof window.navigation === "object" && window.navigation && typeof window.navigation.addEventListener === "function") {
    try {
      window.navigation.addEventListener("navigatesuccess", notifyRouteChange);
    } catch (_err) {
      // Optional Navigation API listener.
    }
  }

  globalThis[BRIDGE_KEY] = Object.freeze({
    isActive: isEmulationActive,
    isLockHeld: () => keepaliveLockHeld,
    pulse: pulseWakeup,
  });
})();
