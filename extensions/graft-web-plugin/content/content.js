(function initWebAntigravityContentScript() {
  "use strict";

  const toolsMod = globalThis.WebAntigravityTools;
  const modesMod = globalThis.WebAntigravityModes;
  const matcherMod = globalThis.WebAntigravityMatcher;
  if (!toolsMod || !modesMod || !matcherMod) {
    console.warn("[web-antigravity] shared modules missing; aborting.");
    return;
  }

  const { STORAGE_KEYS, normalizeSettings, normalizeSyncedPluginTools } = toolsMod;
  const {
    extractGeminiTabContext,
    extractConversationId,
    sanitizeConversationTitle,
    normalizeConversations,
    resolveEffectivePolicy,
  } = modesMod;
  const {
    MAX_CARD_TEXT_LENGTH,
    DIALOG_APPROVAL_HINT_RE,
    classifyButtonLabel,
    matchAppNames,
    matchTools,
    evaluatePrompt,
  } = matcherMod;

  const ACTIVE_ATTR = "data-web-antigravity-active";
  const WAKEUP_EVENT = "web-antigravity:wakeup";
  const ROUTE_CHANGE_EVENT = "web-antigravity:routechange";

  const DIALOG_SELECTOR =
    '[role="dialog"], [role="alertdialog"], mat-dialog-container, mat-bottom-sheet-container, dialog[open]';
  const BUTTON_SELECTOR =
    'button, [role="button"], input[type="button"], input[type="submit"]';
  const EXCLUDED_SELECTOR =
    'pre, code, textarea, input[type="text"], [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]';
  const MAX_SHADOW_DEPTH = 8;
  const MAX_COMPOSED_DEPTH = 64;
  const MAX_CARD_ANCESTOR_STEPS = 12;
  const MAX_INLINE_CODE_APP_TEXT_LEN = 64;
  const APPROVAL_COOLDOWN_MS = 1500;
  const MAX_RECENT_APPROVALS = 64;
  const SCAN_THROTTLE_MS = 200;
  const BLOCK_TAGS = new Set([
    "ADDRESS", "ARTICLE", "ASIDE", "BLOCKQUOTE", "BR", "BUTTON", "DD", "DETAILS",
    "DIALOG", "DIV", "DL", "DT", "FIELDSET", "FIGCAPTION", "FIGURE", "FOOTER",
    "FORM", "H1", "H2", "H3", "H4", "H5", "H6", "HEADER", "HGROUP", "HR", "LI",
    "MAIN", "NAV", "OL", "P", "PRE", "SECTION", "SUMMARY", "TABLE", "TBODY", "TD",
    "TFOOT", "TH", "THEAD", "TR", "UL",
  ]);

  const OBSERVE_OPTIONS = {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["open", "hidden", "inert", "disabled", "aria-disabled", "aria-hidden", "style", "class"],
  };

  let currentSettings = normalizeSettings(null);
  let currentConversations = {};
  let currentSyncedPluginTools = {};
  let currentActiveSandboxTier = "";
  let currentTabCtx = extractGeminiTabContext(location.pathname);
  let currentCid = currentTabCtx ? currentTabCtx.cid : extractConversationId(location.pathname);
  let currentTitle = sanitizeConversationTitle(document.title);
  let currentPolicy = resolveEffectivePolicy(currentSettings, currentCid, currentConversations, {
    isDraft: Boolean(currentTabCtx && currentTabCtx.isDraft),
  });
  let policyEpoch = 0;
  let lastReportedMeta = "";
  let settingsLoadedFromEvent = false;
  let conversationsLoadedFromEvent = false;

  const observedRoots = new WeakSet();
  const activeShadowRoots = new Set();
  const actedButtons = new WeakSet();
  const pendingButtons = new WeakSet();
  const recentApprovals = new Map(); // sig -> timestamp ms
  const dryRunSeenButtons = new WeakMap(); // button -> policyEpoch
  const skipSeenContainers = new WeakMap(); // container -> `${policyEpoch}:${reason}:${blockedTool}:${tools}`
  const knownInlineCards = new WeakSet();
  let activeStyleCache = null;
  let scanScheduled = false;
  let lastDiagnostic = null;

  function deriveActiveSandboxTier(snapshot) {
    if (!snapshot || typeof snapshot !== "object" || !Array.isArray(snapshot.agents)) return "";
    const online = snapshot.agents.filter((a) => a && a.status === "online");
    if (online.length === 1 && typeof online[0].sandbox_tier === "string") {
      return online[0].sandbox_tier;
    }
    return "";
  }

  function pruneRecentApprovals(now) {
    for (const [key, ts] of recentApprovals.entries()) {
      if (now - ts >= APPROVAL_COOLDOWN_MS) {
        recentApprovals.delete(key);
      }
    }
    while (recentApprovals.size > MAX_RECENT_APPROVALS) {
      const oldest = recentApprovals.keys().next().value;
      if (oldest === undefined) break;
      recentApprovals.delete(oldest);
    }
  }

  function approvalCooldownKey(decision) {
    const toolsKey = [...(decision.matchedTools || [])].sort().join(",");
    return `${currentCid || "draft"}|${toolsKey}|${decision.buttonKind || ""}`;
  }

  function isApprovalCoolingDown(decision) {
    const now = Date.now();
    pruneRecentApprovals(now);
    const key = approvalCooldownKey(decision);
    const prev = recentApprovals.get(key);
    return typeof prev === "number" && now - prev < APPROVAL_COOLDOWN_MS;
  }

  function markApprovalCooldown(decision) {
    const now = Date.now();
    pruneRecentApprovals(now);
    recentApprovals.set(approvalCooldownKey(decision), now);
  }

  function applyKeepaliveAttribute() {
    const root = document.documentElement;
    if (!root) return;
    if (currentPolicy.shouldKeepalive) {
      if (root.getAttribute(ACTIVE_ATTR) !== "1") {
        root.setAttribute(ACTIVE_ATTR, "1");
      }
    } else if (root.hasAttribute(ACTIVE_ATTR)) {
      root.removeAttribute(ACTIVE_ATTR);
    }
  }

  function recomputePolicy() {
    currentPolicy = resolveEffectivePolicy(currentSettings, currentCid, currentConversations, {
      isDraft: Boolean(currentTabCtx && currentTabCtx.isDraft),
    });
    applyKeepaliveAttribute();
  }

  async function reportConversationMeta(force = false) {
    if (!currentCid) return;
    const sig = `${currentCid}|${currentTitle}|${location.pathname}`;
    if (!force && sig === lastReportedMeta) return;
    lastReportedMeta = sig;
    try {
      await chrome.runtime.sendMessage({
        type: "SYNC_TAB_META",
        cid: currentCid,
        title: currentTitle,
        url: location.origin + location.pathname,
      });
    } catch (_err) {
      // Service worker may be restarting; next wakeup/scan retries cleanly.
    }
  }

  function syncConversationContext(forceReport = false) {
    const prevTitle = currentTitle;
    const prevDraft = Boolean(currentTabCtx && currentTabCtx.isDraft);
    const nextTabCtx = extractGeminiTabContext(location.pathname);
    const nextCid = nextTabCtx ? nextTabCtx.cid : extractConversationId(location.pathname);
    const nextDraft = Boolean(nextTabCtx && nextTabCtx.isDraft);
    const nextTitle = sanitizeConversationTitle(document.title);
    const cidChanged = nextCid !== currentCid || nextDraft !== prevDraft;
    currentTabCtx = nextTabCtx;
    let titleChanged = false;
    if (cidChanged) {
      currentCid = nextCid;
      policyEpoch += 1;
      recentApprovals.clear();
      // Gemini SPA updates pathname before document.title; avoid poisoning the new cid with the previous title.
      currentTitle = nextTitle && nextTitle !== prevTitle ? nextTitle : "";
      titleChanged = Boolean(currentTitle);
    } else if (nextTitle && nextTitle !== currentTitle) {
      currentTitle = nextTitle;
      titleChanged = true;
    }
    recomputePolicy();
    if (cidChanged || titleChanged || forceReport) {
      void reportConversationMeta(forceReport);
    }
  }

  function composedParent(node) {
    if (!node) return null;
    if (node.parentElement) return node.parentElement;
    const root = node.getRootNode && node.getRootNode();
    if (root && root !== document && root.host) {
      return root.host;
    }
    return null;
  }

  function getStyleCached(el, cache) {
    if (!el || !globalThis.getComputedStyle) return null;
    if (!cache) return globalThis.getComputedStyle(el) || null;
    let st = cache.get(el);
    if (st === undefined) {
      st = globalThis.getComputedStyle(el) || null;
      cache.set(el, st);
    }
    return st;
  }

  function isStyleHidden(st) {
    if (!st) return false;
    return st.display === "none" || st.visibility === "hidden" || Number.parseFloat(st.opacity || "1") === 0;
  }

  function isHiddenInComposedTree(el, styleCache) {
    let cur = el;
    for (let i = 0; i < MAX_COMPOSED_DEPTH && cur; i += 1) {
      if (cur.hasAttribute && (cur.hasAttribute("inert") || cur.hasAttribute("hidden"))) {
        return true;
      }
      if (cur.getAttribute && cur.getAttribute("aria-hidden") === "true") {
        return true;
      }
      if (cur.nodeType === 1 && isStyleHidden(getStyleCached(cur, styleCache))) {
        return true;
      }
      cur = composedParent(cur);
    }
    return false;
  }

  function isElementVisible(el, styleCache = activeStyleCache) {
    if (!el || !el.isConnected) return false;
    if (el.disabled === true) return false;
    if (el.getAttribute && el.getAttribute("aria-disabled") === "true") return false;
    if (isHiddenInComposedTree(el, styleCache)) return false;

    const style = getStyleCached(el, styleCache);
    if (style && (isStyleHidden(style) || style.pointerEvents === "none")) {
      return false;
    }
    if (el.getBoundingClientRect) {
      const rect = el.getBoundingClientRect();
      if (rect.width <= 0 || rect.height <= 0) return false;
    }
    return true;
  }

  function isExcludedElement(el) {
    if (!el) return false;
    if (el.isContentEditable) return true;
    if (!el.closest) return false;
    return Boolean(el.closest(EXCLUDED_SELECTOR));
  }

  function isInExplicitDialog(el) {
    let cur = el;
    for (let i = 0; i < MAX_COMPOSED_DEPTH && cur; i += 1) {
      if (cur.matches && cur.matches(DIALOG_SELECTOR)) return cur;
      cur = composedParent(cur);
    }
    return null;
  }

  function isInTrackedPrompt(el) {
    let cur = el;
    for (let i = 0; i < MAX_COMPOSED_DEPTH && cur; i += 1) {
      if (cur.matches && cur.matches(DIALOG_SELECTOR)) return true;
      if (knownInlineCards.has(cur)) return true;
      cur = composedParent(cur);
    }
    return false;
  }

  function getButtonLabel(el) {
    if (!el) return "";
    if (el.tagName === "INPUT") {
      return (el.value || el.getAttribute("aria-label") || "").trim();
    }
    const text = (el.innerText || el.textContent || "").trim();
    if (text) return text;
    return (el.getAttribute("aria-label") || el.getAttribute("title") || "").trim();
  }

  function getContainerText(container, options = {}) {
    if (!container) return "";
    const excludeEditableAndCode = Boolean(options.excludeEditableAndCode);
    const hiddenSelector = excludeEditableAndCode
      ? 'pre, textarea, input, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"], script, style, noscript, template, [hidden], [inert], [aria-hidden="true"]'
      : 'pre, script, style, noscript, template, [hidden], [inert], [aria-hidden="true"]';
    if (
      excludeEditableAndCode &&
      (container.isContentEditable ||
        (container.closest &&
          container.closest('pre, textarea, input, [contenteditable="true"], [contenteditable=""], [contenteditable="plaintext-only"]')))
    ) {
      return "";
    }
    // Walk visible composed DOM (including open shadow roots and <slot> assigned nodes)
    // while joining inline spans without extra spaces so split tokens like
    // <span>github_</span><span>merge_pr</span> cannot bypass higher-tier detection.
    // Short inline <code> badges (<= 64 chars, single-line, outside <pre>) are preserved for appText
    // so prompts like "Allow <code>graft</code> to run..." match cleanly while code blocks stay excluded.
    const styleCache = options.styleCache || activeStyleCache || new Map();
    const isHiddenElement = (el) => {
      if (!el || el.nodeType !== 1) return false;
      if (excludeEditableAndCode && el.isContentEditable) return true;
      if (el.matches && el.matches(hiddenSelector)) {
        return true;
      }
      if (excludeEditableAndCode && el.tagName && el.tagName.toUpperCase() === "CODE") {
        const rawCode = (el.textContent || "").trim();
        if (!rawCode || rawCode.length > MAX_INLINE_CODE_APP_TEXT_LEN || rawCode.includes("\n")) {
          return true;
        }
      }
      const st = getStyleCached(el, styleCache);
      if (isStyleHidden(st)) {
        return true;
      }
      // Reject zero-font-size elements during app-name matching while keeping tool inspection intact.
      if (excludeEditableAndCode && st && Number.parseFloat(st.fontSize || "12") === 0) {
        return true;
      }
      return false;
    };
    if (isHiddenElement(container)) return "";
    if (container.childNodes) {
      const chunks = [];
      const visited = new WeakSet();
      const pushSpace = () => {
        if (chunks.length > 0 && chunks[chunks.length - 1] !== " ") {
          chunks.push(" ");
        }
      };
      const walk = (node, depth) => {
        if (!node || depth > MAX_COMPOSED_DEPTH) return;
        if (node.nodeType === 3) {
          if (node.nodeValue) chunks.push(node.nodeValue);
          return;
        }
        if (node.nodeType !== 1) return;
        if (visited.has(node)) return;
        visited.add(node);
        if (isHiddenElement(node)) return;
        const tag = node.tagName ? node.tagName.toUpperCase() : "";
        const isBlock = BLOCK_TAGS.has(tag);
        if (isBlock) pushSpace();
        if (tag === "SLOT" && typeof node.assignedNodes === "function") {
          const assigned = node.assignedNodes({ flatten: true });
          const children = assigned.length > 0 ? assigned : node.childNodes;
          for (const child of children) {
            walk(child, depth + 1);
          }
        } else if (node.shadowRoot && node.shadowRoot.childNodes) {
          for (const child of node.shadowRoot.childNodes) {
            walk(child, depth + 1);
          }
        } else {
          for (const child of node.childNodes) {
            walk(child, depth + 1);
          }
        }
        if (isBlock) pushSpace();
      };
      walk(container, 0);
      return chunks.join("").replace(/\s+/g, " ").trim();
    }
    return (container.innerText || container.textContent || "").replace(/\s+/g, " ").trim();
  }

  function pruneShadowRoots() {
    for (const sr of activeShadowRoots) {
      if (!sr.host || !sr.host.isConnected) {
        activeShadowRoots.delete(sr);
      }
    }
  }

  function discoverShadowRootsInSubtree(root, depth = 0) {
    if (!root || !root.querySelectorAll || depth >= MAX_SHADOW_DEPTH) return;
    if (root.nodeType === 1 && root.shadowRoot) {
      observeRoot(root.shadowRoot);
      discoverShadowRootsInSubtree(root.shadowRoot, depth + 1);
    }
    const all = root.querySelectorAll("*");
    for (const node of all) {
      if (node.shadowRoot) {
        observeRoot(node.shadowRoot);
        discoverShadowRootsInSubtree(node.shadowRoot, depth + 1);
      }
    }
  }

  function queryCachedRoots(selector) {
    pruneShadowRoots();
    const out = [];
    if (document.querySelectorAll) {
      for (const el of document.querySelectorAll(selector)) {
        out.push(el);
      }
    }
    for (const sr of activeShadowRoots) {
      if (!sr.querySelectorAll) continue;
      for (const el of sr.querySelectorAll(selector)) {
        out.push(el);
      }
    }
    return out;
  }

  function nodeContainsContainer(container, node) {
    let cur = node;
    for (let i = 0; i < MAX_COMPOSED_DEPTH && cur; i += 1) {
      if (cur === container) return true;
      cur = composedParent(cur);
    }
    return false;
  }

  function observeRoot(root) {
    if (!root || observedRoots.has(root)) return;
    observedRoots.add(root);
    if (root !== document && root !== document.documentElement && root.host) {
      activeShadowRoots.add(root);
    }
    try {
      observer.observe(root, OBSERVE_OPTIONS);
    } catch (err) {
      console.warn("[web-antigravity] observer attach failed:", err);
    }
  }

  function collectButtons(container) {
    const raw = [];
    if (container && container.querySelectorAll) {
      for (const el of container.querySelectorAll(BUTTON_SELECTOR)) {
        raw.push(el);
      }
    }
    pruneShadowRoots();
    for (const sr of activeShadowRoots) {
      if (!sr.host || !nodeContainsContainer(container, sr.host)) continue;
      for (const el of sr.querySelectorAll(BUTTON_SELECTOR)) {
        raw.push(el);
      }
    }
    const seen = new Set();
    const buttons = [];
    for (const el of raw) {
      if (seen.has(el)) continue;
      seen.add(el);
      if (isExcludedElement(el)) continue;
      if (!isElementVisible(el)) continue;
      const label = getButtonLabel(el);
      if (!label) continue;
      buttons.push({ label, ref: el });
    }
    return buttons;
  }

  function getProseLengthWithoutButtons(containerText, buttons) {
    let rem = containerText || "";
    for (const b of buttons || []) {
      if (b && b.label) {
        rem = rem.split(b.label).join(" ");
      }
    }
    return rem.replace(/\s+/g, " ").trim().length;
  }

  function findInlineCardContainer(allowBtn) {
    let cur = composedParent(allowBtn);
    let fallbackActionBar = null;
    let baseNegCount = 0;

    for (let step = 0; step < MAX_CARD_ANCESTOR_STEPS && cur; step += 1) {
      const tag = cur.tagName ? cur.tagName.toLowerCase() : "";
      if (tag === "body" || tag === "html" || tag === "main") break;
      if (cur.getAttribute && cur.getAttribute("role") === "main") break;

      const text = getContainerText(cur);
      if (text.length > MAX_CARD_TEXT_LENGTH) break;

      const buttons = collectButtons(cur);
      const negCount = buttons.filter((b) => classifyButtonLabel(b.label) === "negative").length;
      if (negCount > 0) {
        if (baseNegCount === 0) {
          baseNegCount = negCount;
        } else if (negCount > baseNegCount) {
          // Stop before swallowing a sibling confirmation card in the chat stream.
          break;
        }
        const appText = getContainerText(cur, { excludeEditableAndCode: true });
        const candidate = {
          container: cur,
          text,
          appText,
          buttons,
          isExplicitDialog: false,
        };
        if (!fallbackActionBar) fallbackActionBar = candidate;

        // Avoid stopping early on a pure ".card-actions" button row that lacks header/body context.
        const proseLen = getProseLengthWithoutButtons(text, buttons);
        const hasContext =
          proseLen >= 8 &&
          (matchAppNames(appText, currentSettings.appNames).length > 0 ||
            matchTools(text, {
              settings: currentPolicy.effectiveSettings,
              syncedPluginTools: currentSyncedPluginTools,
              activeAgentSandboxTier: currentActiveSandboxTier,
            }).length > 0 ||
            DIALOG_APPROVAL_HINT_RE.test(text));
        if (hasContext) {
          return candidate;
        }
      }
      cur = composedParent(cur);
    }
    return fallbackActionBar;
  }

  function collectCandidates() {
    const candidates = [];
    const seenContainers = new Set();

    const dialogs = queryCachedRoots(DIALOG_SELECTOR);
    for (const dialog of dialogs) {
      if (seenContainers.has(dialog)) continue;
      if (!isElementVisible(dialog)) continue;
      seenContainers.add(dialog);
      candidates.push({
        container: dialog,
        text: getContainerText(dialog),
        appText: getContainerText(dialog, { excludeEditableAndCode: true }),
        buttons: collectButtons(dialog),
        isExplicitDialog: true,
      });
    }

    const allButtons = queryCachedRoots(BUTTON_SELECTOR);
    for (const btn of allButtons) {
      if (isExcludedElement(btn)) continue;
      if (isInExplicitDialog(btn)) continue;
      if (!isElementVisible(btn)) continue;
      const kind = classifyButtonLabel(getButtonLabel(btn));
      if (kind !== "always" && kind !== "single") continue;

      const card = findInlineCardContainer(btn);
      if (!card || seenContainers.has(card.container)) continue;
      knownInlineCards.add(card.container);
      seenContainers.add(card.container);
      candidates.push(card);
    }

    return candidates;
  }

  function buildDiagnostic(candidate, decision) {
    const c = candidate.container;
    return {
      ts: new Date().toISOString(),
      cid: currentCid || null,
      convTitle: currentTitle || null,
      mode: decision.mode || currentPolicy.mode,
      keepaliveActive: currentPolicy.shouldKeepalive,
      tag: c.tagName ? c.tagName.toLowerCase() : "",
      role: (c.getAttribute && c.getAttribute("role")) || "",
      isExplicitDialog: candidate.isExplicitDialog,
      textLength: candidate.text.length,
      buttonLabels: candidate.buttons.map((b) => b.label).slice(0, 12),
      action: decision.action,
      reason: decision.reason || null,
      buttonKind: decision.buttonKind || null,
      riskTier: decision.riskTier || null,
      matchedTools: decision.matchedTools || [],
      matchedApps: decision.matchedApps || [],
      blockedTool: decision.blockedTool || null,
    };
  }

  async function recordOutcome(statField, logEntry, diagnostic) {
    lastDiagnostic = diagnostic;
    try {
      const res = await chrome.runtime.sendMessage({
        type: "RECORD_OUTCOME",
        statField,
        logEntry,
        diagnostic,
      });
      if (res && res.ok === false) {
        console.warn("[web-antigravity] service worker rejected outcome:", res.error || res);
      }
    } catch (err) {
      console.warn("[web-antigravity] failed to report outcome:", err);
    }
  }

  function scheduleApprove(candidate, initialDecision) {
    const targetBtn = initialDecision.button.ref;
    if (!targetBtn || actedButtons.has(targetBtn) || pendingButtons.has(targetBtn)) {
      return;
    }

    if (initialDecision.dryRun) {
      if (dryRunSeenButtons.get(targetBtn) === policyEpoch) return;
      dryRunSeenButtons.set(targetBtn, policyEpoch);
      const diagnostic = buildDiagnostic(candidate, { ...initialDecision, action: "dry_run" });
      void recordOutcome(
        "dryRunHits",
        {
          ts: diagnostic.ts,
          cid: currentCid || "",
          convTitle: currentTitle || "",
          mode: initialDecision.mode || currentPolicy.mode,
          action: "dry_run",
          buttonKind: initialDecision.buttonKind,
          buttonText: initialDecision.button.label.slice(0, 40),
          tools: initialDecision.matchedTools,
          riskTier: initialDecision.riskTier,
          reason: "dry_run",
        },
        diagnostic,
      );
      return;
    }

    if (isApprovalCoolingDown(initialDecision)) {
      return;
    }

    pendingButtons.add(targetBtn);
    const scheduledEpoch = policyEpoch;
    const delay = currentSettings.clickDelayMs;

    globalThis.setTimeout(() => {
      pendingButtons.delete(targetBtn);
      // Re-sync SPA route before checking policyEpoch so pushState navigation to a Review chat cancels pending clicks.
      syncConversationContext(false);
      if (scheduledEpoch !== policyEpoch) return;
      if (!currentSettings.enabled || currentSettings.dryRun || currentPolicy.reviewMode) return;
      if (!candidate.container.isConnected || !targetBtn.isConnected) return;
      const prevCache = activeStyleCache;
      activeStyleCache = new Map();
      try {
        if (!isElementVisible(targetBtn) || actedButtons.has(targetBtn)) return;

        const freshCandidate = {
          container: candidate.container,
          text: getContainerText(candidate.container),
          appText: getContainerText(candidate.container, { excludeEditableAndCode: true }),
          buttons: collectButtons(candidate.container),
          isExplicitDialog: candidate.isExplicitDialog,
        };
        const freshDecision = evaluatePrompt({
          text: freshCandidate.text,
          appText: freshCandidate.appText,
          buttons: freshCandidate.buttons,
          isExplicitDialog: freshCandidate.isExplicitDialog,
          settings: currentPolicy.effectiveSettings,
          mode: currentPolicy.mode,
          syncedPluginTools: currentSyncedPluginTools,
          activeAgentSandboxTier: currentActiveSandboxTier,
        });
        if (freshDecision.action !== "approve" || freshDecision.dryRun) return;
        if (isApprovalCoolingDown(freshDecision)) return;

        const freshBtn = freshDecision.button.ref;
        if (!freshBtn || freshBtn !== targetBtn || actedButtons.has(freshBtn) || !isElementVisible(freshBtn)) return;

        actedButtons.add(freshBtn);
        const diagnostic = buildDiagnostic(freshCandidate, freshDecision);
        try {
          freshBtn.click();
          markApprovalCooldown(freshDecision);
          void recordOutcome(
            "approved",
            {
              ts: diagnostic.ts,
              cid: currentCid || "",
              convTitle: currentTitle || "",
              mode: freshDecision.mode || currentPolicy.mode,
              action: "approve",
              buttonKind: freshDecision.buttonKind,
              buttonText: freshDecision.button.label.slice(0, 40),
              tools: freshDecision.matchedTools,
              riskTier: freshDecision.riskTier,
              reason: null,
            },
            diagnostic,
          );
        } catch (err) {
          actedButtons.delete(freshBtn);
          console.warn("[web-antigravity] click failed:", err);
        }
      } finally {
        activeStyleCache = prevCache;
      }
    }, delay);
  }

  function scanOnce() {
    syncConversationContext(false);
    if (!currentSettings.enabled) return { scanned: 0, matched: 0 };
    const prevCache = activeStyleCache;
    activeStyleCache = new Map();
    try {
      const candidates = collectCandidates();
      let matched = 0;

      for (const candidate of candidates) {
        const decision = evaluatePrompt({
          text: candidate.text,
          appText: candidate.appText,
          buttons: candidate.buttons,
          isExplicitDialog: candidate.isExplicitDialog,
          settings: currentPolicy.effectiveSettings,
          mode: currentPolicy.mode,
          syncedPluginTools: currentSyncedPluginTools,
          activeAgentSandboxTier: currentActiveSandboxTier,
        });

        if (decision.action === "ignore") continue;
        matched += 1;

        if (decision.action === "approve") {
          scheduleApprove(candidate, decision);
          continue;
        }

        if (decision.action === "skip") {
          const sig = `${policyEpoch}:${decision.reason}:${decision.blockedTool || ""}:${(decision.matchedTools || []).join(",")}`;
          if (skipSeenContainers.get(candidate.container) === sig) continue;
          skipSeenContainers.set(candidate.container, sig);

          const diagnostic = buildDiagnostic(candidate, decision);
          void recordOutcome(
            "skipped",
            {
              ts: diagnostic.ts,
              cid: currentCid || "",
              convTitle: currentTitle || "",
              mode: decision.mode || currentPolicy.mode,
              action: "skip",
              buttonKind: null,
              buttonText: null,
              tools: decision.matchedTools || [],
              riskTier: decision.riskTier || null,
              reason: decision.reason || "skipped",
              blockedTool: decision.blockedTool || null,
            },
            diagnostic,
          );
        }
      }
      return { scanned: candidates.length, matched };
    } finally {
      activeStyleCache = prevCache;
    }
  }

  function nodeIsRelevantForScan(node) {
    if (!node || node.nodeType !== 1) return false;
    if (node.shadowRoot) return true;
    if (node.matches && (node.matches(DIALOG_SELECTOR) || node.matches(BUTTON_SELECTOR))) {
      return true;
    }
    if (node.querySelector && (node.querySelector(DIALOG_SELECTOR) || node.querySelector(BUTTON_SELECTOR))) {
      return true;
    }
    return false;
  }

  function scheduleScan() {
    if (scanScheduled) return;
    scanScheduled = true;
    globalThis.setTimeout(() => {
      scanScheduled = false;
      scanOnce();
    }, SCAN_THROTTLE_MS);
  }

  const observer = new MutationObserver((records) => {
    let shouldScan = false;
    for (const rec of records) {
      if (rec.type === "attributes") {
        if (
          rec.attributeName === "open" ||
          rec.attributeName === "hidden" ||
          rec.attributeName === "inert" ||
          rec.attributeName === "aria-hidden" ||
          rec.attributeName === "disabled" ||
          rec.attributeName === "aria-disabled" ||
          ((rec.attributeName === "style" || rec.attributeName === "class") &&
            nodeIsRelevantForScan(rec.target))
        ) {
          shouldScan = true;
        }
        continue;
      }
      if (rec.type === "characterData") {
        const hostEl = rec.target && rec.target.parentElement ? rec.target.parentElement : rec.target;
        if (!shouldScan && hostEl && isInTrackedPrompt(hostEl)) {
          shouldScan = true;
        }
        continue;
      }
      if (rec.type === "childList") {
        if (!shouldScan && rec.target && isInTrackedPrompt(rec.target)) {
          shouldScan = true;
        }
        for (const added of rec.addedNodes) {
          if (added.nodeType !== 1) continue;
          discoverShadowRootsInSubtree(added, 0);
          if (!shouldScan && nodeIsRelevantForScan(added)) {
            shouldScan = true;
          }
        }
        if (!shouldScan) {
          for (const removed of rec.removedNodes) {
            if (nodeIsRelevantForScan(removed)) {
              shouldScan = true;
              break;
            }
          }
        }
      }
    }
    if (shouldScan) {
      scheduleScan();
    } else if (extractConversationId(location.pathname) !== currentCid) {
      syncConversationContext(false);
    }
  });

  async function bootstrap() {
    try {
      const stored = await chrome.storage.local.get([
        STORAGE_KEYS.settings,
        STORAGE_KEYS.conversations,
        STORAGE_KEYS.syncedPluginTools,
        STORAGE_KEYS.consoleSnapshot,
      ]);
      if (!settingsLoadedFromEvent) {
        currentSettings = normalizeSettings(stored[STORAGE_KEYS.settings]);
      }
      if (!conversationsLoadedFromEvent) {
        currentConversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
      }
      currentSyncedPluginTools = normalizeSyncedPluginTools(stored[STORAGE_KEYS.syncedPluginTools]);
      currentActiveSandboxTier = deriveActiveSandboxTier(stored[STORAGE_KEYS.consoleSnapshot]);
    } catch (err) {
      console.warn("[web-antigravity] failed to load settings:", err);
      if (!settingsLoadedFromEvent) {
        currentSettings = normalizeSettings(null);
      }
      if (!conversationsLoadedFromEvent) {
        currentConversations = {};
      }
    }

    syncConversationContext(true);
    const root = document.documentElement || document;
    observeRoot(root);
    discoverShadowRootsInSubtree(root, 0);

    if (typeof window.addEventListener === "function") {
      window.addEventListener("popstate", () => {
        syncConversationContext(false);
        scheduleScan();
      });
      window.addEventListener("hashchange", () => {
        syncConversationContext(false);
        scheduleScan();
      });
      window.addEventListener(ROUTE_CHANGE_EVENT, () => {
        syncConversationContext(false);
        scheduleScan();
      });
    }
    if (typeof document.addEventListener === "function") {
      document.addEventListener("visibilitychange", () => {
        if (!document.hidden) {
          syncConversationContext(false);
          scheduleScan();
        }
      });
    }
    scheduleScan();
  }

  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;
    let changed = false;
    if (changes[STORAGE_KEYS.settings]) {
      settingsLoadedFromEvent = true;
      currentSettings = normalizeSettings(changes[STORAGE_KEYS.settings].newValue);
      changed = true;
    }
    if (changes[STORAGE_KEYS.conversations]) {
      conversationsLoadedFromEvent = true;
      currentConversations = normalizeConversations(changes[STORAGE_KEYS.conversations].newValue);
      changed = true;
    }
    if (changes[STORAGE_KEYS.syncedPluginTools]) {
      currentSyncedPluginTools = normalizeSyncedPluginTools(changes[STORAGE_KEYS.syncedPluginTools].newValue);
      changed = true;
    }
    if (changes[STORAGE_KEYS.consoleSnapshot]) {
      currentActiveSandboxTier = deriveActiveSandboxTier(changes[STORAGE_KEYS.consoleSnapshot].newValue);
      changed = true;
    }
    if (changed) {
      policyEpoch += 1;
      recentApprovals.clear();
      recomputePolicy();
      scheduleScan();
    }
  });

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (!sender || sender.id !== chrome.runtime.id) return false;
    if (!message || typeof message !== "object") return false;

    if (message.type === "KEEPALIVE_WAKEUP") {
      syncConversationContext(false);
      if (currentPolicy.shouldKeepalive) {
        window.dispatchEvent(new CustomEvent(WAKEUP_EVENT));
      }
      const summary = scanOnce();
      sendResponse({ ok: true, cid: currentCid, mode: currentPolicy.mode, summary });
      return false;
    }

    if (message.type === "GET_TAB_STATUS") {
      syncConversationContext(false);
      sendResponse({
        ok: true,
        cid: currentCid,
        isDraft: Boolean(currentTabCtx && currentTabCtx.isDraft),
        gemId: currentTabCtx && currentTabCtx.gemId ? currentTabCtx.gemId : "",
        kind: currentTabCtx && currentTabCtx.kind ? currentTabCtx.kind : "",
        title: currentTitle,
        url: location.origin + location.pathname,
        mode: currentPolicy.mode,
        keepaliveActive: currentPolicy.shouldKeepalive,
        attached: true,
      });
      return false;
    }

    if (message.type === "RESCAN_NOW") {
      recentApprovals.clear();
      discoverShadowRootsInSubtree(document.documentElement || document, 0);
      const summary = scanOnce();
      sendResponse({ ok: true, summary, lastDiagnostic });
      return false;
    }

    if (message.type === "GET_DIAGNOSTIC") {
      (async () => {
        try {
          syncConversationContext(false);
          discoverShadowRootsInSubtree(document.documentElement || document, 0);
          const prevCache = activeStyleCache;
          activeStyleCache = new Map();
          let candidates;
          try {
            candidates = collectCandidates().map((c) => {
              const decision = evaluatePrompt({
                text: c.text,
                appText: c.appText,
                buttons: c.buttons,
                isExplicitDialog: c.isExplicitDialog,
                settings: currentPolicy.effectiveSettings,
                mode: currentPolicy.mode,
                syncedPluginTools: currentSyncedPluginTools,
                activeAgentSandboxTier: currentActiveSandboxTier,
              });
              return buildDiagnostic(c, decision);
            });
          } finally {
            activeStyleCache = prevCache;
          }
          sendResponse({
            ok: true,
            url: location.origin + location.pathname,
            cid: currentCid || null,
            isDraft: Boolean(currentTabCtx && currentTabCtx.isDraft),
            gemId: currentTabCtx && currentTabCtx.gemId ? currentTabCtx.gemId : null,
            mode: currentPolicy.mode,
            keepaliveActive: currentPolicy.shouldKeepalive,
            activeSandboxTier: currentActiveSandboxTier || null,
            syncedPluginToolCount: Object.keys(currentSyncedPluginTools).length,
            candidateCount: candidates.length,
            candidates: candidates.slice(0, 8),
            lastDiagnostic,
            settings: currentSettings,
          });
        } catch (err) {
          sendResponse({ ok: false, error: String(err) });
        }
      })();
      return true;
    }

    return false;
  });

  void bootstrap();
})();
