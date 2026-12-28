(function initGraftGeminiMirror() {
  "use strict";

  // Read-only DOM mirror & explicit user-initiated prompt relay for Antigravity Workbench.
  // 100% network-free: zero network/cookie/RPC hooks.
  const adapter = globalThis.GraftGeminiDomAdapter;
  const modesMod = globalThis.WebAntigravityModes;
  if (!adapter || !modesMod) {
    return;
  }

  const { extractConversationSnapshot, locateComposer } = adapter;
  const { extractGeminiTabContext, sanitizeConversationTitle } = modesMod;
  const MIRROR_THROTTLE_MS = 450;

  let watchActive = false;
  let mirrorTimer = null;
  let lastDigest = "";
  let observer = null;

  function attachObserver() {
    if (observer || typeof MutationObserver !== "function" || !document.documentElement) return;
    observer = new MutationObserver(() => {
      if (watchActive) {
        scheduleMirrorPush();
      }
    });
    observer.observe(document.documentElement, {
      childList: true,
      subtree: true,
      characterData: true,
    });
  }

  function detachObserver() {
    if (mirrorTimer !== null) {
      globalThis.clearTimeout(mirrorTimer);
      mirrorTimer = null;
    }
    if (observer) {
      try {
        observer.disconnect();
      } catch (_err) {
        // Ignore observer disconnect errors.
      }
      observer = null;
    }
  }

  function setWatchActive(next) {
    const enabled = next === true;
    watchActive = enabled;
    if (enabled) {
      attachObserver();
    } else {
      lastDigest = "";
      detachObserver();
    }
  }

  function currentMeta() {
    const ctx = extractGeminiTabContext(location.pathname);
    return {
      cid: (ctx && ctx.cid) || "",
      isDraft: Boolean(ctx && ctx.isDraft),
      gemId: (ctx && ctx.gemId) || "",
      kind: (ctx && ctx.kind) || "",
      title: sanitizeConversationTitle(document.title || ""),
      url: location.origin + location.pathname,
    };
  }

  function buildSnapshotPayload() {
    const meta = currentMeta();
    const snapshot = extractConversationSnapshot(document, meta);
    const composer = locateComposer(document);
    return {
      ok: true,
      meta,
      snapshot,
      composerReady: Boolean(composer && composer.input),
      canAutoSend: Boolean(composer && composer.sendButton),
    };
  }

  async function pushMirrorFrame() {
    if (!watchActive) return;
    const payload = buildSnapshotPayload();
    const turnCount = payload.snapshot && Array.isArray(payload.snapshot.turns) ? payload.snapshot.turns.length : 0;
    const lastTurn = turnCount > 0 ? payload.snapshot.turns[turnCount - 1].text : "";
    const digest = `${payload.meta.cid}|${payload.meta.title}|${turnCount}|${lastTurn.length}|${lastTurn.slice(-64)}`;
    if (digest === lastDigest) return;
    lastDigest = digest;
    try {
      await chrome.runtime.sendMessage({
        type: "WORKBENCH_MIRROR_UPDATE",
        meta: payload.meta,
        snapshot: payload.snapshot,
        composerReady: payload.composerReady,
      });
    } catch (_err) {
      // Service worker or workbench may have closed; stop passive pushing until re-requested.
      setWatchActive(false);
    }
  }

  function scheduleMirrorPush() {
    if (!watchActive || mirrorTimer !== null) return;
    mirrorTimer = globalThis.setTimeout(() => {
      mirrorTimer = null;
      void pushMirrorFrame();
    }, MIRROR_THROTTLE_MS);
  }

  function fillComposerInput(input, text) {
    const clean = String(text || "");
    if (String(input.tagName || "").toUpperCase() === "TEXTAREA" || String(input.tagName || "").toUpperCase() === "INPUT") {
      input.focus();
      input.value = clean;
      if (typeof Event === "function") {
        input.dispatchEvent(new Event("input", { bubbles: true }));
        input.dispatchEvent(new Event("change", { bubbles: true }));
      }
      return;
    }
    input.focus();
    input.textContent = clean;
    if (typeof InputEvent === "function") {
      input.dispatchEvent(new InputEvent("input", { bubbles: true, data: clean, inputType: "insertText" }));
    } else if (typeof Event === "function") {
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
  }

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id) return false;
    if (!message || typeof message !== "object") return false;

    if (message.type === "WORKBENCH_GET_SNAPSHOT") {
      if (message.watch === true) {
        setWatchActive(true);
      }
      sendResponse(buildSnapshotPayload());
      return false;
    }

    if (message.type === "WORKBENCH_SET_WATCH") {
      setWatchActive(message.watch === true);
      sendResponse({ ok: true, watch: watchActive });
      return false;
    }

    if (message.type === "WORKBENCH_SUBMIT_PROMPT") {
      const text = typeof message.text === "string" ? message.text.trim() : "";
      if (!text) {
        sendResponse({ ok: false, error: "empty_prompt" });
        return false;
      }
      const composer = locateComposer(document);
      if (!composer || !composer.input) {
        sendResponse({ ok: false, error: "composer_not_found" });
        return false;
      }
      fillComposerInput(composer.input, text);
      let sent = false;
      if (message.autoSend === true && composer.sendButton && !composer.sendButton.disabled) {
        globalThis.setTimeout(() => {
          try {
            composer.sendButton.click();
          } catch (_err) {
            // Leave draft in composer if button click is rejected by host page.
          }
        }, 60);
        sent = true;
      }
      sendResponse({ ok: true, drafted: true, sent });
      return false;
    }

    return false;
  });
})();
