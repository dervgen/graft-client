importScripts(
  "../shared/i18n.js",
  "../shared/tools.js",
  "../shared/modes.js",
  "./console-client.js",
  "./rtc-signaling-bridge.js",
);

const {
  STORAGE_KEYS,
  MAX_LOGS,
  cloneDefaults,
  normalizeSettings,
  normalizeStats,
  normalizeSyncedPluginTools,
} = self.WebAntigravityTools;
const {
  CONV_MODES,
  isValidConversationId,
  extractGeminiTabContext,
  extractConversationInfo,
  sanitizeConversationTitle,
  normalizeConversations,
  resolveEffectivePolicy,
} = self.WebAntigravityModes;
const consoleClientMod = self.GraftConsoleClient || null;

const KEEPALIVE_ALARM = "web-antigravity-keepalive";
const AUTO_GROUPED_SESSION_KEY = "autoGroupedTabs";
const DRAFT_TAB_MODES_SESSION_KEY = "draftTabModes";
const CONSOLE_PORT_NAME = "graft-sidepanel-console";
const WORKBENCH_MIRROR_PORT_NAME = "graft-workbench-mirror";
const WORKBENCH_RTC_PORT_NAME =
  (self.GraftRTCSignalingBridge && self.GraftRTCSignalingBridge.WORKBENCH_RTC_PORT_NAME) ||
  "graft-workbench-rtc";
const VALID_STAT_FIELDS = new Set(["approved", "skipped", "dryRunHits"]);
const VALID_LOG_ACTIONS = new Set(["approve", "skip", "dry_run"]);
const VALID_DIAG_ACTIONS = new Set(["approve", "skip", "dry_run", "ignore"]);
const VALID_BUTTON_KINDS = new Set(["always", "single"]);
const VALID_RISK_TIERS = new Set(["A", "B", "C", "unknown"]);
const CONTENT_SCRIPT_ALLOWED_TYPES = new Set(["RECORD_OUTCOME", "SYNC_TAB_META", "WORKBENCH_MIRROR_UPDATE"]);
const GEMINI_URL_PATTERNS = ["https://gemini.google.com/*"];
let storageQueue = Promise.resolve();
let protectionQueue = Promise.resolve();
let autoGroupedMemory = {};
let autoGroupedLoaded = false;
let draftTabModesMemory = {};
let draftTabModesLoaded = false;
const activeConsolePorts = new Set();
const activeWorkbenchPorts = new Set();
let consoleStreamAbort = null;
let consoleStreamActive = false;
let consoleStreamReconnectTimer = null;
let consoleStreamBackoffMs = 1500;
let consoleLastEventId = "";
let consoleAuthEpoch = 0;

function hasSessionStorage() {
  return Boolean(
    chrome.storage &&
      chrome.storage.session &&
      typeof chrome.storage.session.get === "function" &&
      typeof chrome.storage.session.set === "function",
  );
}

async function loadAutoGroupedTabs() {
  if (!autoGroupedLoaded && hasSessionStorage()) {
    try {
      const stored = await chrome.storage.session.get(AUTO_GROUPED_SESSION_KEY);
      const raw = stored && stored[AUTO_GROUPED_SESSION_KEY];
      if (raw && typeof raw === "object") {
        const clean = {};
        for (const [k, v] of Object.entries(raw)) {
          if (/^\d+$/.test(k) && v === true) clean[k] = true;
        }
        autoGroupedMemory = clean;
      }
    } catch (_err) {
      // Ignore session storage errors and fall back to in-memory tracking.
    }
    autoGroupedLoaded = true;
  }
  return autoGroupedMemory;
}

async function saveAutoGroupedTabs(nextMap) {
  autoGroupedMemory = nextMap;
  autoGroupedLoaded = true;
  if (hasSessionStorage()) {
    try {
      await chrome.storage.session.set({ [AUTO_GROUPED_SESSION_KEY]: nextMap });
    } catch (_err) {
      // Keep in-memory copy if session storage write fails transiently.
    }
  }
}

async function loadDraftTabModes() {
  if (!draftTabModesLoaded && hasSessionStorage()) {
    try {
      const stored = await chrome.storage.session.get(DRAFT_TAB_MODES_SESSION_KEY);
      const raw = stored && stored[DRAFT_TAB_MODES_SESSION_KEY];
      if (raw && typeof raw === "object") {
        const clean = {};
        for (const [k, v] of Object.entries(raw)) {
          if (/^\d+$/.test(k) && typeof v === "string" && CONV_MODES.includes(v)) {
            clean[k] = v;
          }
        }
        draftTabModesMemory = clean;
      }
    } catch (_err) {
      // Fall back to in-memory map.
    }
    draftTabModesLoaded = true;
  }
  return draftTabModesMemory;
}

async function saveDraftTabModes(nextMap) {
  draftTabModesMemory = nextMap;
  draftTabModesLoaded = true;
  if (hasSessionStorage()) {
    try {
      await chrome.storage.session.set({ [DRAFT_TAB_MODES_SESSION_KEY]: nextMap });
    } catch (_err) {
      // Keep in-memory copy if session storage write fails transiently.
    }
  }
}

function enqueueProtectionTask(fn) {
  const run = async (prev) => {
    try {
      await prev;
    } catch (_err) {
      // Prior protection task already handled its error.
    }
    return fn();
  };
  const next = run(protectionQueue);
  protectionQueue = next.catch((err) => {
    console.warn("[web-antigravity] protection queue task failed:", err);
  });
  return next;
}

function capStringArray(raw, maxItems, maxLen) {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((item) => typeof item === "string")
    .slice(0, maxItems)
    .map((item) => item.slice(0, maxLen));
}

function sanitizeLogEntry(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (typeof raw.action !== "string" || !VALID_LOG_ACTIONS.has(raw.action)) return null;
  return {
    ts: typeof raw.ts === "string" ? raw.ts.slice(0, 40) : new Date().toISOString(),
    cid: isValidConversationId(raw.cid) ? raw.cid : "",
    convTitle: sanitizeConversationTitle(raw.convTitle || ""),
    mode: typeof raw.mode === "string" && CONV_MODES.includes(raw.mode) ? raw.mode : "",
    action: raw.action,
    buttonKind:
      typeof raw.buttonKind === "string" && VALID_BUTTON_KINDS.has(raw.buttonKind)
        ? raw.buttonKind
        : null,
    buttonText: typeof raw.buttonText === "string" ? raw.buttonText.slice(0, 80) : null,
    tools: capStringArray(raw.tools, 30, 64),
    riskTier:
      typeof raw.riskTier === "string" && VALID_RISK_TIERS.has(raw.riskTier)
        ? raw.riskTier
        : null,
    reason: typeof raw.reason === "string" ? raw.reason.slice(0, 64) : null,
    blockedTool: typeof raw.blockedTool === "string" ? raw.blockedTool.slice(0, 64) : null,
  };
}

function sanitizeDiagnostic(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (typeof raw.action !== "string" || !VALID_DIAG_ACTIONS.has(raw.action)) return null;
  return {
    ts: typeof raw.ts === "string" ? raw.ts.slice(0, 40) : new Date().toISOString(),
    cid: isValidConversationId(raw.cid) ? raw.cid : null,
    convTitle: sanitizeConversationTitle(raw.convTitle || "") || null,
    mode: typeof raw.mode === "string" && CONV_MODES.includes(raw.mode) ? raw.mode : "",
    keepaliveActive: raw.keepaliveActive === true,
    tag: typeof raw.tag === "string" ? raw.tag.slice(0, 32) : "",
    role: typeof raw.role === "string" ? raw.role.slice(0, 32) : "",
    isExplicitDialog: raw.isExplicitDialog === true,
    textLength:
      typeof raw.textLength === "number" && Number.isFinite(raw.textLength) && raw.textLength >= 0
        ? Math.min(100000, Math.floor(raw.textLength))
        : 0,
    buttonLabels: capStringArray(raw.buttonLabels, 12, 80),
    action: raw.action,
    reason: typeof raw.reason === "string" ? raw.reason.slice(0, 64) : null,
    buttonKind:
      typeof raw.buttonKind === "string" && VALID_BUTTON_KINDS.has(raw.buttonKind)
        ? raw.buttonKind
        : null,
    riskTier:
      typeof raw.riskTier === "string" && VALID_RISK_TIERS.has(raw.riskTier)
        ? raw.riskTier
        : null,
    matchedTools: capStringArray(raw.matchedTools, 30, 64),
    matchedApps: capStringArray(raw.matchedApps, 20, 64),
    blockedTool: typeof raw.blockedTool === "string" ? raw.blockedTool.slice(0, 64) : null,
  };
}

function enqueueStorageWrite(fn) {
  const run = async (prev) => {
    try {
      await prev;
    } catch (_err) {
      // Prior storage task already handled its error.
    }
    return fn();
  };
  const next = run(storageQueue);
  storageQueue = next.catch((err) => {
    console.warn("[web-antigravity] storage queue task failed:", err);
  });
  return next;
}

async function configureSidePanelBehavior() {
  if (!chrome.sidePanel || typeof chrome.sidePanel.setPanelBehavior !== "function") {
    return;
  }
  try {
    await chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true });
  } catch (err) {
    console.warn("[web-antigravity] sidePanel.setPanelBehavior failed:", err);
  }
}

async function syncBadge() {
  try {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.settings,
      STORAGE_KEYS.stats,
      STORAGE_KEYS.consoleSnapshot,
    ]);
    const settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
    const stats = normalizeStats(stored[STORAGE_KEYS.stats]);
    const snap = stored[STORAGE_KEYS.consoleSnapshot];
    const pendingApprovals =
      snap && Array.isArray(snap.pending_approvals) ? snap.pending_approvals.length : 0;

    if (pendingApprovals > 0) {
      await chrome.action.setBadgeText({ text: `!${Math.min(99, pendingApprovals)}` });
      await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
      return;
    }
    if (!settings.enabled) {
      await chrome.action.setBadgeText({ text: "OFF" });
      await chrome.action.setBadgeBackgroundColor({ color: "#64748b" });
      return;
    }
    if (settings.dryRun) {
      await chrome.action.setBadgeText({ text: "DRY" });
      await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
      return;
    }
    const count = stats.approved;
    const text = count <= 0 ? "" : count > 999 ? "999+" : String(count);
    await chrome.action.setBadgeText({ text });
    await chrome.action.setBadgeBackgroundColor({ color: "#0f766e" });
  } catch (err) {
    console.warn("[web-antigravity] badge sync failed:", err);
  }
}

async function ensureDefaults() {
  await configureSidePanelBehavior();
  await enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.settings,
      STORAGE_KEYS.conversations,
      STORAGE_KEYS.stats,
      STORAGE_KEYS.logs,
    ]);
    const updates = {};
    updates[STORAGE_KEYS.settings] = stored[STORAGE_KEYS.settings]
      ? normalizeSettings(stored[STORAGE_KEYS.settings])
      : cloneDefaults();
    updates[STORAGE_KEYS.conversations] = normalizeConversations(stored[STORAGE_KEYS.conversations]);
    updates[STORAGE_KEYS.stats] = normalizeStats(stored[STORAGE_KEYS.stats]);
    updates[STORAGE_KEYS.logs] = Array.isArray(stored[STORAGE_KEYS.logs])
      ? stored[STORAGE_KEYS.logs].map(sanitizeLogEntry).filter(Boolean).slice(0, MAX_LOGS)
      : [];
    await chrome.storage.local.set(updates);
  });
  await syncBadge();
  await syncProtectionAndAlarm();
}

async function findOrCreateGroup(windowId, title) {
  if (!chrome.tabGroups || typeof chrome.tabGroups.query !== "function") {
    return null;
  }
  const existing = await chrome.tabGroups.query({ windowId, title });
  if (existing && existing.length > 0) {
    return existing[0].id;
  }
  return null;
}

async function groupTab(tab, title) {
  if (!tab || typeof tab.id !== "number" || typeof tab.windowId !== "number") {
    return { ok: false, error: "invalid tab" };
  }
  try {
    const existingGroupId = await findOrCreateGroup(tab.windowId, title);
    if (existingGroupId !== null) {
      if (tab.groupId !== existingGroupId) {
        await chrome.tabs.group({ groupId: existingGroupId, tabIds: [tab.id] });
      }
      return { ok: true, groupId: existingGroupId };
    }
    const newGroupId = await chrome.tabs.group({
      tabIds: [tab.id],
      createProperties: { windowId: tab.windowId },
    });
    if (chrome.tabGroups && typeof chrome.tabGroups.update === "function") {
      await chrome.tabGroups.update(newGroupId, { title, color: "cyan" });
    }
    return { ok: true, groupId: newGroupId };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

function syncProtectionAndAlarm() {
  return enqueueProtectionTask(async () => {
    try {
      const stored = await chrome.storage.local.get([
        STORAGE_KEYS.settings,
        STORAGE_KEYS.conversations,
      ]);
      const settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
      const conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
      const tabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
      const autoGrouped = { ...(await loadAutoGroupedTabs()) };
      let autoChanged = false;
      const seenGeminiTabIds = new Set();

      let anyNeedsKeepalive = false;
      for (const tab of tabs) {
        if (typeof tab.id !== "number") continue;
        seenGeminiTabIds.add(tab.id);
        const tabKey = String(tab.id);
        const info = extractConversationInfo(tab.url || "");
        const policy = resolveEffectivePolicy(settings, info ? info.cid : "", conversations);
        if (policy.shouldKeepalive) {
          anyNeedsKeepalive = true;
        }
        if (typeof tab.autoDiscardable === "boolean") {
          const wantAutoDiscardable = !policy.shouldPreventDiscard;
          if (tab.autoDiscardable !== wantAutoDiscardable) {
            try {
              await chrome.tabs.update(tab.id, { autoDiscardable: wantAutoDiscardable });
            } catch (_err) {
              // Tab may have closed between query and update.
            }
          }
        }
        if (policy.shouldGroup && info) {
          const prevGroupId = tab.groupId;
          const res = await groupTab(tab, settings.tabGroupTitle);
          if (res.ok && prevGroupId !== res.groupId && !autoGrouped[tabKey]) {
            autoGrouped[tabKey] = true;
            autoChanged = true;
          }
        } else if (autoGrouped[tabKey]) {
          // Only auto-ungroup tabs previously grouped by this extension and still inside our managed group.
          try {
            if (typeof tab.groupId === "number" && tab.groupId >= 0) {
              const managedGroupId = await findOrCreateGroup(tab.windowId, settings.tabGroupTitle);
              if (managedGroupId !== null && tab.groupId === managedGroupId) {
                await chrome.tabs.ungroup(tab.id);
              }
            }
          } catch (_err) {
            // Ignore tab race errors.
          }
          delete autoGrouped[tabKey];
          autoChanged = true;
        }
      }

      // Release auto-grouped tabs that closed or navigated away from Gemini.
      for (const tabKey of Object.keys(autoGrouped)) {
        const tabId = Number.parseInt(tabKey, 10);
        if (seenGeminiTabIds.has(tabId)) continue;
        try {
          const tab = await chrome.tabs.get(tabId);
          if (tab) {
            if (typeof tab.groupId === "number" && tab.groupId >= 0) {
              const managedGroupId = await findOrCreateGroup(tab.windowId, settings.tabGroupTitle);
              if (managedGroupId !== null && tab.groupId === managedGroupId) {
                await chrome.tabs.ungroup(tabId);
              }
            }
            if (typeof tab.autoDiscardable === "boolean" && !tab.autoDiscardable) {
              await chrome.tabs.update(tabId, { autoDiscardable: true });
            }
          }
        } catch (_err) {
          // Tab already closed.
        }
        delete autoGrouped[tabKey];
        autoChanged = true;
      }

      if (autoChanged) {
        await saveAutoGroupedTabs(autoGrouped);
      }

      if (chrome.alarms) {
        if (anyNeedsKeepalive) {
          const existing = await chrome.alarms.get(KEEPALIVE_ALARM);
          if (!existing) {
            await chrome.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
          }
        } else {
          await chrome.alarms.clear(KEEPALIVE_ALARM);
        }
      }
    } catch (err) {
      console.warn("[web-antigravity] syncProtectionAndAlarm failed:", err);
    }
  });
}

async function wakeKeepaliveTabs() {
  try {
    const stored = await chrome.storage.local.get([
      STORAGE_KEYS.settings,
      STORAGE_KEYS.conversations,
    ]);
    const settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
    const conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
    if (!settings.enabled || !settings.backgroundKeepalive) {
      if (chrome.alarms) await chrome.alarms.clear(KEEPALIVE_ALARM);
      return;
    }

    const tabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
    let activeCount = 0;
    for (const tab of tabs) {
      if (typeof tab.id !== "number") continue;
      const info = extractConversationInfo(tab.url || "");
      const policy = resolveEffectivePolicy(settings, info ? info.cid : "", conversations);
      if (!policy.shouldKeepalive) continue;
      activeCount += 1;
      try {
        await chrome.tabs.sendMessage(tab.id, { type: "KEEPALIVE_WAKEUP" });
      } catch (_err) {
        // Tab opened before extension install/reload or still loading.
      }
    }
    if (activeCount === 0 && chrome.alarms) {
      await chrome.alarms.clear(KEEPALIVE_ALARM);
    }
  } catch (err) {
    console.warn("[web-antigravity] keepalive tick failed:", err);
  }
}

async function recordOutcome(message) {
  const statField = typeof message.statField === "string" ? message.statField : "";
  const logEntry = sanitizeLogEntry(message.logEntry);
  const diagnostic = sanitizeDiagnostic(message.diagnostic);

  await enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get([STORAGE_KEYS.stats, STORAGE_KEYS.logs]);
    const stats = normalizeStats(stored[STORAGE_KEYS.stats]);
    // Derive stat increments from validated logEntry.action when present to prevent skewed counts.
    if (logEntry) {
      if (logEntry.action === "approve") {
        stats.approved += 1;
        if (logEntry.buttonKind === "always") stats.alwaysAllowed += 1;
        else if (logEntry.buttonKind === "single") stats.singleAllowed += 1;
      } else if (logEntry.action === "skip") {
        stats.skipped += 1;
      } else if (logEntry.action === "dry_run") {
        stats.dryRunHits += 1;
      }
    } else if (VALID_STAT_FIELDS.has(statField)) {
      stats[statField] += 1;
    }
    const logs = Array.isArray(stored[STORAGE_KEYS.logs]) ? stored[STORAGE_KEYS.logs] : [];
    if (logEntry) {
      logs.unshift(logEntry);
      if (logs.length > MAX_LOGS) {
        logs.length = MAX_LOGS;
      }
    }
    const updates = {
      [STORAGE_KEYS.stats]: stats,
      [STORAGE_KEYS.logs]: logs,
    };
    if (diagnostic) {
      updates[STORAGE_KEYS.lastDiagnostic] = diagnostic;
    }
    await chrome.storage.local.set(updates);
  });
}

async function syncTabMeta(message) {
    const info = extractConversationInfo(message.url || message.cid || "");
    if (!info) return false;
    const cleanTitle = sanitizeConversationTitle(message.title || "");
    let wrote = false;
    await enqueueStorageWrite(async () => {
      const stored = await chrome.storage.local.get(STORAGE_KEYS.conversations);
      const conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
      const prev = Object.hasOwn(conversations, info.cid) ? conversations[info.cid] : null;
      const nextTitle = cleanTitle || (prev ? prev.title : "");
      const nextPrefix = info.accountPrefix || (prev ? prev.accountPrefix : "");
      const nextGemId = info.gemId || (prev && prev.gemId ? prev.gemId : "");
      if (
        prev &&
        prev.title === nextTitle &&
        prev.accountPrefix === nextPrefix &&
        (prev.gemId || "") === nextGemId &&
        prev.url === info.url
      ) {
        return;
      }
      const nextEntry = {
        cid: info.cid,
        title: nextTitle,
        mode: prev ? prev.mode : "inherit",
        watched: prev ? prev.watched : false,
        accountPrefix: nextPrefix,
        url: info.url,
        updatedAt: new Date().toISOString(),
      };
      if (nextGemId) nextEntry.gemId = nextGemId;
      conversations[info.cid] = nextEntry;
      await chrome.storage.local.set({
        [STORAGE_KEYS.conversations]: normalizeConversations(conversations),
      });
      wrote = true;
    });
    return wrote;
}

async function setConversationMode(message) {
  const info = extractConversationInfo(message.url || message.cid || "");
  if (!info) {
    return { ok: false, error: "invalid_conversation" };
  }
  const hasMode = typeof message.mode === "string" && CONV_MODES.includes(message.mode);
  const cleanTitle = sanitizeConversationTitle(message.title || "");
  let savedEntry = null;

  await enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get(STORAGE_KEYS.conversations);
    const conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
    const prev = Object.hasOwn(conversations, info.cid) ? conversations[info.cid] : null;
    const nextMode = hasMode ? message.mode : prev ? prev.mode : "inherit";
    const nextWatched =
      typeof message.watched === "boolean"
        ? message.watched
        : nextMode === "turbo"
          ? true
          : prev
            ? prev.watched
            : false;
    savedEntry = {
      cid: info.cid,
      title: cleanTitle || (prev ? prev.title : ""),
      mode: nextMode,
      watched: nextWatched,
      accountPrefix: info.accountPrefix || (prev ? prev.accountPrefix : ""),
      url: info.url,
      updatedAt: new Date().toISOString(),
    };
    if (info.gemId || (prev && prev.gemId)) {
      savedEntry.gemId = info.gemId || prev.gemId;
    }
    conversations[info.cid] = savedEntry;
    await chrome.storage.local.set({
      [STORAGE_KEYS.conversations]: normalizeConversations(conversations),
    });
  });

  await syncProtectionAndAlarm();
  return { ok: true, entry: savedEntry };
}

async function removeConversation(message) {
  const info = extractConversationInfo(message.cid || "");
  if (!info) {
    return { ok: false, error: "invalid_conversation" };
  }
  await enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get(STORAGE_KEYS.conversations);
    const conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
    delete conversations[info.cid];
    await chrome.storage.local.set({ [STORAGE_KEYS.conversations]: conversations });
  });

  if (message.ungroup) {
    await enqueueProtectionTask(async () => {
      const storedSettings = await chrome.storage.local.get(STORAGE_KEYS.settings);
      const settings = normalizeSettings(storedSettings[STORAGE_KEYS.settings]);
      const tabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
      const autoGrouped = { ...(await loadAutoGroupedTabs()) };
      let autoChanged = false;
      for (const tab of tabs) {
        if (typeof tab.id !== "number") continue;
        const tabInfo = extractConversationInfo(tab.url || "");
        if (!tabInfo || tabInfo.cid !== info.cid) continue;
        try {
          if (typeof tab.groupId === "number" && tab.groupId >= 0) {
            const managedGroupId = await findOrCreateGroup(tab.windowId, settings.tabGroupTitle);
            if (managedGroupId !== null && tab.groupId === managedGroupId) {
              await chrome.tabs.ungroup(tab.id);
            }
          }
          if (autoGrouped[String(tab.id)]) {
            delete autoGrouped[String(tab.id)];
            autoChanged = true;
          }
          await chrome.tabs.update(tab.id, { autoDiscardable: true });
        } catch (_err) {
          // Ignore tab races.
        }
      }
      if (autoChanged) {
        await saveAutoGroupedTabs(autoGrouped);
      }
    });
  }
  await syncProtectionAndAlarm();
  return { ok: true };
}

async function focusOrOpenConversation(message) {
  const info = extractConversationInfo(message.url || message.cid || "");
  if (!info) return { ok: false, error: "invalid_conversation" };

  const tabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
  for (const tab of tabs) {
    const tabInfo = extractConversationInfo(tab.url || "");
    if (tabInfo && tabInfo.cid === info.cid && typeof tab.id === "number") {
      await chrome.tabs.update(tab.id, { active: true });
      if (typeof tab.windowId === "number") {
        await chrome.windows.update(tab.windowId, { focused: true });
      }
      return { ok: true, tabId: tab.id, reused: true };
    }
  }

  const created = await chrome.tabs.create({ url: info.url, active: true });
  await syncProtectionAndAlarm();
  return { ok: true, tabId: created.id, reused: false };
}

async function groupTabNow(message) {
  const tabId = message.tabId;
  if (typeof tabId !== "number") {
    return { ok: false, error: "invalid_tab_id" };
  }
  return enqueueProtectionTask(async () => {
    const stored = await chrome.storage.local.get(STORAGE_KEYS.settings);
    const settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
    const tab = await chrome.tabs.get(tabId);
    if (!tab || typeof tab.url !== "string" || !tab.url.startsWith("https://gemini.google.com/")) {
      return { ok: false, error: "unsupported_tab_origin" };
    }
    const res = await groupTab(tab, settings.tabGroupTitle);
    if (res.ok) {
      // Explicit manual grouping opts this tab out of automatic ungrouping.
      const autoGrouped = { ...(await loadAutoGroupedTabs()) };
      if (autoGrouped[String(tabId)]) {
        delete autoGrouped[String(tabId)];
        await saveAutoGroupedTabs(autoGrouped);
      }
    }
    return { ...res, title: settings.tabGroupTitle };
  });
}

async function setDraftTabMode(message) {
  const tabId = message.tabId;
  const mode = typeof message.mode === "string" && CONV_MODES.includes(message.mode) ? message.mode : "inherit";
  if (typeof tabId !== "number") {
    return { ok: false, error: "invalid_tab_id" };
  }
  const map = { ...(await loadDraftTabModes()) };
  if (mode === "inherit") {
    delete map[String(tabId)];
  } else {
    map[String(tabId)] = mode;
  }
  await saveDraftTabModes(map);
  return { ok: true, tabId, mode };
}

async function promoteDraftTabIfNeeded(tabId, tabUrl, tabTitle) {
  const map = await loadDraftTabModes();
  const key = String(tabId);
  if (!Object.hasOwn(map, key)) return;
  const info = extractConversationInfo(tabUrl || "");
  if (!info) return;
  const presetMode = map[key];
  const nextMap = { ...map };
  delete nextMap[key];
  await saveDraftTabModes(nextMap);
  if (presetMode && presetMode !== "inherit") {
    await setConversationMode({
      cid: info.cid,
      url: info.url,
      title: tabTitle || "",
      mode: presetMode,
    });
  }
}

function getConsoleClient() {
  if (!consoleClientMod || typeof consoleClientMod.createConsoleClient !== "function") {
    throw new Error("console_client_unavailable");
  }
  const manifest =
    chrome.runtime && typeof chrome.runtime.getManifest === "function"
      ? chrome.runtime.getManifest()
      : null;
  const clientVersion = manifest && manifest.version ? manifest.version : "0.3.0";
  return consoleClientMod.createConsoleClient(undefined, { clientVersion });
}

function sanitizeConsoleAuth(raw) {
  if (!raw || typeof raw !== "object") return null;
  if (typeof raw.baseURL !== "string" || typeof raw.token !== "string") return null;
  const token = raw.token.trim();
  if (!token) return null;
  let origin;
  try {
    origin = consoleClientMod ? consoleClientMod.validateConsoleOrigin(raw.baseURL) : raw.baseURL.trim();
  } catch (_err) {
    return null;
  }
  return {
    baseURL: origin,
    token,
    pluginId: typeof raw.pluginId === "string" ? raw.pluginId.slice(0, 64) : "",
    pairedAt: typeof raw.pairedAt === "string" ? raw.pairedAt.slice(0, 40) : new Date().toISOString(),
  };
}

function deriveSyncedPluginToolsFromSnapshot(snapshot) {
  if (!snapshot || typeof snapshot !== "object" || !Array.isArray(snapshot.agents)) {
    return {};
  }
  const collected = [];
  for (const ag of snapshot.agents) {
    if (!ag || ag.status !== "online" || !Array.isArray(ag.plugin_tools)) continue;
    for (const pt of ag.plugin_tools) {
      if (pt && typeof pt.name === "string") {
        collected.push(pt);
      }
    }
  }
  return normalizeSyncedPluginTools(collected);
}

function sanitizeConsoleSnapshot(raw) {
  if (!raw || typeof raw !== "object") return null;
  const agents = Array.isArray(raw.agents)
    ? raw.agents.slice(0, 32).map((a) => ({
        id: typeof a.id === "string" ? a.id.slice(0, 64) : "",
        name: typeof a.name === "string" ? a.name.slice(0, 64) : "",
        status: typeof a.status === "string" ? a.status.slice(0, 24) : "offline",
        os: typeof a.os === "string" ? a.os.slice(0, 24) : "",
        sandbox_tier: typeof a.sandbox_tier === "string" ? a.sandbox_tier.slice(0, 40) : "",
        version: typeof a.version === "string" ? a.version.slice(0, 32) : "",
        capabilities_ext: Array.isArray(a.capabilities_ext)
          ? a.capabilities_ext
              .filter((cap) => typeof cap === "string" && cap.trim().length > 0)
              .slice(0, 32)
              .map((cap) => cap.trim().slice(0, 64))
          : [],
        plugin_tools: Array.isArray(a.plugin_tools) ? a.plugin_tools.slice(0, 64) : [],
      }))
    : [];
  const active_calls = Array.isArray(raw.active_calls)
    ? raw.active_calls.slice(0, 64).map((c) => ({
        call_id: typeof c.call_id === "string" ? c.call_id.slice(0, 64) : "",
        agent_id: typeof c.agent_id === "string" ? c.agent_id.slice(0, 64) : "",
        agent_name: typeof c.agent_name === "string" ? c.agent_name.slice(0, 64) : "",
        workspace_id: typeof c.workspace_id === "string" ? c.workspace_id.slice(0, 64) : "",
        tool: typeof c.tool === "string" ? c.tool.slice(0, 80) : "",
        risk_tier: typeof c.risk_tier === "string" ? c.risk_tier.slice(0, 16) : "",
        started_at_ms:
          typeof c.started_at_ms === "number" && Number.isFinite(c.started_at_ms) ? c.started_at_ms : 0,
        started_at: typeof c.started_at === "string" ? c.started_at.slice(0, 40) : "",
      }))
    : [];
  const pending_approvals = Array.isArray(raw.pending_approvals)
    ? raw.pending_approvals.slice(0, 32).map((p) => ({
        approval_id: typeof p.approval_id === "string" ? p.approval_id.slice(0, 64) : "",
        agent_id: typeof p.agent_id === "string" ? p.agent_id.slice(0, 64) : "",
        agent_name: typeof p.agent_name === "string" ? p.agent_name.slice(0, 64) : "",
        tool: typeof p.tool === "string" ? p.tool.slice(0, 80) : "",
        risk_tier: typeof p.risk_tier === "string" ? p.risk_tier.slice(0, 16) : "",
        reason: typeof p.reason === "string" ? p.reason.slice(0, 160) : "",
        summary: typeof p.summary === "string" ? p.summary.slice(0, 240) : "",
        expires_at_ms:
          typeof p.expires_at_ms === "number" && Number.isFinite(p.expires_at_ms) ? p.expires_at_ms : 0,
        expires_at: typeof p.expires_at === "string" ? p.expires_at.slice(0, 40) : "",
      }))
    : [];
  const recent_calls = Array.isArray(raw.recent_calls)
    ? raw.recent_calls.slice(0, 32).map((r) => ({
        call_id: typeof r.call_id === "string" ? r.call_id.slice(0, 64) : "",
        agent_id: typeof r.agent_id === "string" ? r.agent_id.slice(0, 64) : "",
        agent_name: typeof r.agent_name === "string" ? r.agent_name.slice(0, 64) : "",
        tool: typeof r.tool === "string" ? r.tool.slice(0, 80) : "",
        status: typeof r.status === "string" ? r.status.slice(0, 24) : "",
        started_at_ms:
          typeof r.started_at_ms === "number" && Number.isFinite(r.started_at_ms) ? r.started_at_ms : 0,
        duration_ms: typeof r.duration_ms === "number" && Number.isFinite(r.duration_ms) ? r.duration_ms : 0,
      }))
    : [];
  return {
    agents,
    active_calls,
    pending_approvals,
    recent_calls,
    policy_revision:
      typeof raw.policy_revision === "number" && Number.isFinite(raw.policy_revision)
        ? raw.policy_revision
        : 0,
    updatedAt: new Date().toISOString(),
  };
}

function broadcastConsoleState(payload) {
  for (const port of activeConsolePorts) {
    try {
      port.postMessage(payload);
    } catch (_err) {
      activeConsolePorts.delete(port);
    }
  }
}

function stopConsoleStream() {
  if (consoleStreamReconnectTimer !== null) {
    clearTimeout(consoleStreamReconnectTimer);
    consoleStreamReconnectTimer = null;
  }
  if (consoleStreamAbort) {
    try {
      consoleStreamAbort.abort();
    } catch (_err) {
      // Ignore abort race.
    }
    consoleStreamAbort = null;
  }
  consoleStreamActive = false;
  broadcastConsoleState({ type: "CONSOLE_STREAM_STATE", live: false });
}

async function loadConsoleAuth() {
  const stored = await chrome.storage.local.get(STORAGE_KEYS.consoleAuth);
  return sanitizeConsoleAuth(stored[STORAGE_KEYS.consoleAuth]);
}

async function refreshConsoleSnapshot() {
  const epoch = consoleAuthEpoch;
  const auth = await loadConsoleAuth();
  if (!auth || epoch !== consoleAuthEpoch) {
    return { ok: false, error: "not_paired" };
  }
  const client = getConsoleClient();
  const rawSnap = await client.fetchSnapshot(auth.baseURL, auth.token);
  if (epoch !== consoleAuthEpoch) {
    return { ok: false, error: "stale_auth_epoch" };
  }
  const snapshot = sanitizeConsoleSnapshot(rawSnap);
  const syncedPluginTools = deriveSyncedPluginToolsFromSnapshot(snapshot);
  let committed = false;
  await enqueueStorageWrite(async () => {
    if (epoch !== consoleAuthEpoch) return;
    const cur = await chrome.storage.local.get(STORAGE_KEYS.consoleAuth);
    if (!sanitizeConsoleAuth(cur[STORAGE_KEYS.consoleAuth])) return;
    await chrome.storage.local.set({
      [STORAGE_KEYS.consoleSnapshot]: snapshot,
      [STORAGE_KEYS.syncedPluginTools]: syncedPluginTools,
    });
    committed = true;
  });
  if (!committed) {
    return { ok: false, error: "stale_auth_epoch" };
  }
  await syncBadge();
  return { ok: true, snapshot, syncedPluginToolCount: Object.keys(syncedPluginTools).length };
}

async function ensureConsoleStream() {
  const epoch = consoleAuthEpoch;
  if (activeConsolePorts.size === 0) {
    stopConsoleStream();
    return;
  }
  const auth = await loadConsoleAuth();
  if (!auth || activeConsolePorts.size === 0 || epoch !== consoleAuthEpoch) {
    stopConsoleStream();
    return;
  }
  if (consoleStreamActive) return;

  consoleStreamActive = true;
  const controller = typeof AbortController === "function" ? new AbortController() : null;
  consoleStreamAbort = controller;

  void (async () => {
    try {
      await refreshConsoleSnapshot();
      if (epoch === consoleAuthEpoch && activeConsolePorts.size > 0 && (!controller || !controller.signal.aborted)) {
        const client = getConsoleClient();
        await client.connectPluginStream(auth.baseURL, auth.token, {
          signal: controller ? controller.signal : undefined,
          lastEventId: consoleLastEventId,
          onOpen: () => {
            consoleStreamBackoffMs = 1500;
            broadcastConsoleState({ type: "CONSOLE_STREAM_STATE", live: true });
          },
          onEvent: (ev) => {
            if (ev && ev.id) consoleLastEventId = ev.id;
            if (
              ev &&
              (ev.event === "agent_status" ||
                ev.event === "call_started" ||
                ev.event === "call_finished" ||
                ev.event === "approval_request" ||
                ev.event === "approval_decided" ||
                ev.event === "policy_updated")
            ) {
              void refreshConsoleSnapshot().catch(() => {});
            }
          },
        });
      }
    } catch (err) {
      if (!controller || !controller.signal.aborted) {
        broadcastConsoleState({ type: "CONSOLE_STREAM_STATE", live: false, error: String(err) });
      }
    } finally {
      if (consoleStreamAbort === controller) {
        consoleStreamAbort = null;
        consoleStreamActive = false;
      }
      broadcastConsoleState({ type: "CONSOLE_STREAM_STATE", live: false });
      if (epoch === consoleAuthEpoch && activeConsolePorts.size > 0 && (!controller || !controller.signal.aborted)) {
        const delay = consoleStreamBackoffMs;
        consoleStreamBackoffMs = Math.min(30000, Math.round(consoleStreamBackoffMs * 1.8));
        consoleStreamReconnectTimer = setTimeout(() => {
          consoleStreamReconnectTimer = null;
          void ensureConsoleStream();
        }, delay);
      }
    }
  })();
}

async function consolePairStart(message) {
  const client = getConsoleClient();
  const baseURL = consoleClientMod.validateConsoleOrigin(message.baseURL || "");
  const name = typeof message.name === "string" && message.name.trim()
    ? message.name.trim().slice(0, 64)
    : "graft-web-plugin";
  const resp = await client.startDevicePairing(baseURL, name);
  return { ok: true, baseURL, pairing: resp };
}

async function consolePairPoll(message) {
  const client = getConsoleClient();
  const baseURL = consoleClientMod.validateConsoleOrigin(message.baseURL || "");
  const deviceCode = typeof message.deviceCode === "string" ? message.deviceCode.trim() : "";
  if (!deviceCode) return { ok: false, error: "missing_device_code" };
  try {
    const resp = await client.pollDeviceToken(baseURL, deviceCode);
    const token = resp && (resp.token || resp.access_token || resp.plugin_token);
    if (!token) {
      return { ok: true, status: "pending", raw: resp };
    }
    const auth = sanitizeConsoleAuth({
      baseURL,
      token,
      pluginId: (resp && (resp.plugin_id || resp.device_id)) || "",
      pairedAt: new Date().toISOString(),
    });
    await enqueueStorageWrite(async () => {
      await chrome.storage.local.set({ [STORAGE_KEYS.consoleAuth]: auth });
    });
    await refreshConsoleSnapshot().catch(() => {});
    void ensureConsoleStream();
    return { ok: true, status: "paired", baseURL: auth.baseURL, pluginId: auth.pluginId };
  } catch (err) {
    if (err && (err.code === "authorization_pending" || err.code === "slow_down" || err.status === 428)) {
      return { ok: true, status: "pending", code: err.code || "authorization_pending" };
    }
    throw err;
  }
}

async function consoleDisconnect() {
  consoleAuthEpoch += 1;
  stopConsoleStream();
  if (rtcSignalingBridge) {
    await rtcSignalingBridge.closeAllSessions();
  }
  let prevAuth = null;
  await enqueueStorageWrite(async () => {
    const stored = await chrome.storage.local.get(STORAGE_KEYS.consoleAuth);
    prevAuth = sanitizeConsoleAuth(stored[STORAGE_KEYS.consoleAuth]);
    await chrome.storage.local.set({
      [STORAGE_KEYS.consoleAuth]: null,
      [STORAGE_KEYS.consoleSnapshot]: null,
      [STORAGE_KEYS.syncedPluginTools]: {},
    });
  });
  await syncBadge();
  if (prevAuth && chrome.permissions && typeof chrome.permissions.remove === "function") {
    try {
      const originPattern = `${new URL(prevAuth.baseURL).origin}/*`;
      if (originPattern !== "https://gemini.google.com/*") {
        await chrome.permissions.remove({ origins: [originPattern] });
      }
    } catch (_err) {
      // Ignore permission removal errors in restricted environments.
    }
  }
  return { ok: true };
}

async function consoleRotateToken() {
  const auth = await loadConsoleAuth();
  if (!auth) return { ok: false, error: "not_paired" };
  const client = getConsoleClient();
  const resp = await client.rotateToken(auth.baseURL, auth.token);
  const nextToken = resp && (resp.token || resp.access_token || resp.plugin_token);
  if (!nextToken) return { ok: false, error: "rotate_missing_token" };
  const nextAuth = sanitizeConsoleAuth({
    ...auth,
    token: nextToken,
    pairedAt: new Date().toISOString(),
  });
  await enqueueStorageWrite(async () => {
    await chrome.storage.local.set({ [STORAGE_KEYS.consoleAuth]: nextAuth });
  });
  stopConsoleStream();
  void ensureConsoleStream();
  return { ok: true };
}

async function consoleKillCall(message) {
  const auth = await loadConsoleAuth();
  if (!auth) return { ok: false, error: "not_paired" };
  const client = getConsoleClient();
  await client.cancelCall(auth.baseURL, auth.token, message.callId, message.reason || "plugin_user_kill");
  await refreshConsoleSnapshot().catch(() => {});
  return { ok: true };
}

async function consoleDecideApproval(message) {
  const auth = await loadConsoleAuth();
  if (!auth) return { ok: false, error: "not_paired" };
  const client = getConsoleClient();
  await client.decideApproval(auth.baseURL, auth.token, message.approvalId, message.decision, message.reason || "");
  await refreshConsoleSnapshot().catch(() => {});
  return { ok: true };
}

const rtcSignalingBridge =
  self.GraftRTCSignalingBridge && typeof self.GraftRTCSignalingBridge.createRTCSignalingBridge === "function"
    ? self.GraftRTCSignalingBridge.createRTCSignalingBridge({
        getConsoleClient,
        loadConsoleAuth,
      })
    : null;

function broadcastWorkbenchMirror(payload) {
  for (const port of [...activeWorkbenchPorts]) {
    try {
      port.postMessage(payload);
    } catch (_err) {
      activeWorkbenchPorts.delete(port);
    }
  }
}

async function disableGeminiMirrorWatchers() {
  if (!chrome.tabs || typeof chrome.tabs.query !== "function") return;
  try {
    const allTabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
    for (const tab of allTabs || []) {
      if (!tab || typeof tab.id !== "number") continue;
      try {
        await chrome.tabs.sendMessage(tab.id, { type: "WORKBENCH_SET_WATCH", watch: false });
      } catch (_err) {
        // Tab may not have content script attached.
      }
    }
  } catch (_err) {
    // Ignore tab query errors during shutdown.
  }
}

function isSupportedGeminiTabUrl(rawUrl) {
  return typeof rawUrl === "string" && rawUrl.startsWith("https://gemini.google.com/");
}

async function listGeminiTabsForWorkbench() {
  if (!chrome.tabs || typeof chrome.tabs.query !== "function") {
    return { ok: true, tabs: [] };
  }
  const allTabs = await chrome.tabs.query({ url: GEMINI_URL_PATTERNS });
  const drafts = await loadDraftTabModes();
  const out = [];
  for (const tab of allTabs || []) {
    if (!tab || typeof tab.id !== "number" || !isSupportedGeminiTabUrl(tab.url)) continue;
    const ctx = extractGeminiTabContext(tab.url);
    out.push({
      tabId: tab.id,
      windowId: tab.windowId,
      active: Boolean(tab.active),
      url: (ctx && ctx.url) || tab.url,
      title: sanitizeConversationTitle(tab.title || ""),
      cid: (ctx && ctx.cid) || "",
      isDraft: Boolean(ctx && ctx.isDraft),
      gemId: (ctx && ctx.gemId) || "",
      kind: (ctx && ctx.kind) || "chat",
      draftMode: drafts[String(tab.id)] || "inherit",
    });
  }
  return { ok: true, tabs: out };
}

async function openWorkbenchTab(message) {
  if (!chrome.tabs || typeof chrome.tabs.create !== "function") {
    return { ok: false, error: "tabs_unavailable" };
  }
  const rawCid = typeof message.cid === "string" && isValidConversationId(message.cid) ? message.cid : "";
  const basePath = `chrome-extension://${chrome.runtime.id}/workbench/workbench.html`;
  const targetUrl = rawCid ? `${basePath}?cid=${encodeURIComponent(rawCid)}` : basePath;
  const allTabs = await chrome.tabs.query({});
  const existing = (allTabs || []).find(
    (t) => t && typeof t.id === "number" && typeof t.url === "string" && t.url.startsWith(basePath),
  );
  if (existing) {
    await chrome.tabs.update(existing.id, { active: true, url: targetUrl });
    if (chrome.windows && typeof chrome.windows.update === "function" && typeof existing.windowId === "number") {
      await chrome.windows.update(existing.windowId, { focused: true });
    }
    return { ok: true, tabId: existing.id, reused: true };
  }
  const created = await chrome.tabs.create({ url: targetUrl, active: true });
  return { ok: true, tabId: created && created.id, reused: false };
}

async function pullGeminiTabForWorkbench(message) {
  const tabId = message && typeof message.tabId === "number" ? message.tabId : -1;
  if (tabId < 0 || !chrome.tabs || typeof chrome.tabs.get !== "function") {
    return { ok: false, error: "invalid_tab" };
  }
  const tab = await chrome.tabs.get(tabId);
  if (!tab || !isSupportedGeminiTabUrl(tab.url)) {
    return { ok: false, error: "unsupported_tab_origin" };
  }
  const reply = await chrome.tabs.sendMessage(tabId, {
    type: "WORKBENCH_GET_SNAPSHOT",
    watch: message.watch !== false,
  });
  return reply && typeof reply === "object" ? { ...reply, tabId } : { ok: false, error: "unattached_tab" };
}

async function sendPromptToGeminiTab(message) {
  const tabId = message && typeof message.tabId === "number" ? message.tabId : -1;
  if (tabId < 0 || !chrome.tabs || typeof chrome.tabs.get !== "function") {
    return { ok: false, error: "invalid_tab" };
  }
  const tab = await chrome.tabs.get(tabId);
  if (!tab || !isSupportedGeminiTabUrl(tab.url)) {
    return { ok: false, error: "unsupported_tab_origin" };
  }
  const reply = await chrome.tabs.sendMessage(tabId, {
    type: "WORKBENCH_SUBMIT_PROMPT",
    text: typeof message.text === "string" ? message.text : "",
    autoSend: message.autoSend === true,
  });
  return reply && typeof reply === "object" ? reply : { ok: false, error: "unattached_tab" };
}

async function clearHistory() {
  const emptyStats = normalizeStats(null);
  await enqueueStorageWrite(async () => {
    await chrome.storage.local.set({
      [STORAGE_KEYS.stats]: emptyStats,
      [STORAGE_KEYS.logs]: [],
      [STORAGE_KEYS.lastDiagnostic]: null,
    });
  });
  return emptyStats;
}

// Register all listeners synchronously at top level (MV3 ephemeral service worker rule).
chrome.runtime.onInstalled.addListener(() => {
  void ensureDefaults();
});

chrome.runtime.onStartup.addListener(() => {
  void configureSidePanelBehavior();
  void syncBadge();
  void syncProtectionAndAlarm();
});

if (chrome.commands && chrome.commands.onCommand) {
  chrome.commands.onCommand.addListener((command) => {
    if (command === "open-workbench") {
      void openWorkbenchTab({});
    }
  });
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (changes[STORAGE_KEYS.settings] || changes[STORAGE_KEYS.stats] || changes[STORAGE_KEYS.consoleSnapshot]) {
    void syncBadge();
  }
  if (changes[STORAGE_KEYS.settings] || changes[STORAGE_KEYS.conversations]) {
    void syncProtectionAndAlarm();
  }
});

if (chrome.runtime && chrome.runtime.onConnect) {
  chrome.runtime.onConnect.addListener((port) => {
    if (!port) return;
    const isKnownPort =
      port.name === CONSOLE_PORT_NAME ||
      port.name === WORKBENCH_MIRROR_PORT_NAME ||
      port.name === WORKBENCH_RTC_PORT_NAME;
    if (!isKnownPort) return;
    const sender = port.sender;
    if (!sender || sender.id !== chrome.runtime.id) return;
    const isExtPage =
      !sender.tab ||
      (typeof sender.url === "string" &&
        sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`));
    if (!isExtPage) {
      try {
        port.disconnect();
      } catch (_err) {
        // Ignore disconnect error.
      }
      return;
    }
    if (port.name === WORKBENCH_RTC_PORT_NAME) {
      if (rtcSignalingBridge) {
        rtcSignalingBridge.attachPort(port);
      }
      return;
    }
    if (port.name === WORKBENCH_MIRROR_PORT_NAME) {
      activeWorkbenchPorts.add(port);
      port.onDisconnect.addListener(() => {
        activeWorkbenchPorts.delete(port);
        if (activeWorkbenchPorts.size === 0) {
          void disableGeminiMirrorWatchers();
        }
      });
      return;
    }
    activeConsolePorts.add(port);
    try {
      port.postMessage({ type: "CONSOLE_STREAM_STATE", live: consoleStreamActive });
    } catch (_err) {
      activeConsolePorts.delete(port);
      return;
    }
    port.onDisconnect.addListener(() => {
      activeConsolePorts.delete(port);
      if (activeConsolePorts.size === 0) {
        stopConsoleStream();
      }
    });
    void ensureConsoleStream();
  });
}

if (chrome.alarms) {
  chrome.alarms.onAlarm.addListener((alarm) => {
    if (alarm && alarm.name === KEEPALIVE_ALARM) {
      void wakeKeepaliveTabs();
    }
  });
}

if (chrome.tabs) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (!changeInfo.url && changeInfo.status !== "complete") return;
    const tabUrl = (changeInfo && changeInfo.url) || (tab && tab.url) || "";
    const isGemini = Boolean(typeof tabUrl === "string" && tabUrl.startsWith("https://gemini.google.com/"));
    if (isGemini) {
      void (async () => {
        await promoteDraftTabIfNeeded(tabId, tabUrl, tab && tab.title);
        await syncProtectionAndAlarm();
      })();
      return;
    }
    void (async () => {
      const drafts = await loadDraftTabModes();
      if (drafts[String(tabId)]) {
        const next = { ...drafts };
        delete next[String(tabId)];
        await saveDraftTabModes(next);
      }
      const autoGrouped = await loadAutoGroupedTabs();
      if (autoGrouped[String(tabId)]) {
        await syncProtectionAndAlarm();
      }
    })();
  });
  chrome.tabs.onRemoved.addListener((tabId) => {
    void (async () => {
      const drafts = await loadDraftTabModes();
      if (drafts[String(tabId)]) {
        const next = { ...drafts };
        delete next[String(tabId)];
        await saveDraftTabModes(next);
      }
      await syncProtectionAndAlarm();
    })();
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (!message || typeof message !== "object") return false;

  const handlers = {
    RECORD_OUTCOME: async () => {
      await recordOutcome(message);
      return { ok: true };
    },
    SYNC_TAB_META: async () => {
      const wrote = await syncTabMeta(message);
      if (!wrote) {
        await syncProtectionAndAlarm();
      }
      return { ok: true };
    },
    SET_CONVERSATION_MODE: async () => setConversationMode(message),
    SET_DRAFT_MODE: async () => setDraftTabMode(message),
    GET_DRAFT_MODE: async () => {
      const map = await loadDraftTabModes();
      const mode = typeof message.tabId === "number" && map[String(message.tabId)] ? map[String(message.tabId)] : "inherit";
      return { ok: true, mode };
    },
    REMOVE_CONVERSATION: async () => removeConversation(message),
    FOCUS_OR_OPEN_CONVERSATION: async () => focusOrOpenConversation(message),
    GROUP_TAB_NOW: async () => groupTabNow(message),
    SYNC_PROTECTION_NOW: async () => {
      await syncProtectionAndAlarm();
      return { ok: true };
    },
    CLEAR_HISTORY: async () => {
      const stats = await clearHistory();
      return { ok: true, stats };
    },
    CONSOLE_PAIR_START: async () => consolePairStart(message),
    CONSOLE_PAIR_POLL: async () => consolePairPoll(message),
    CONSOLE_DISCONNECT: async () => consoleDisconnect(),
    CONSOLE_ROTATE_TOKEN: async () => consoleRotateToken(),
    CONSOLE_REFRESH_SNAPSHOT: async () => refreshConsoleSnapshot(),
    CONSOLE_KILL_CALL: async () => consoleKillCall(message),
    CONSOLE_DECIDE_APPROVAL: async () => consoleDecideApproval(message),
    OPEN_WORKBENCH: async () => openWorkbenchTab(message),
    LIST_GEMINI_TABS: async () => listGeminiTabsForWorkbench(),
    WORKBENCH_PULL_TAB: async () => pullGeminiTabForWorkbench(message),
    WORKBENCH_SEND_PROMPT: async () => sendPromptToGeminiTab(message),
    WORKBENCH_MIRROR_UPDATE: async () => {
      if (sender.tab && typeof sender.tab.id === "number") {
        broadcastWorkbenchMirror({
          type: "WORKBENCH_MIRROR_FRAME",
          tabId: sender.tab.id,
          meta: message.meta || null,
          snapshot: message.snapshot || null,
          composerReady: Boolean(message.composerReady),
        });
      }
      return { ok: true };
    },
  };

  if (typeof message.type !== "string" || !Object.hasOwn(handlers, message.type)) return false;
  const isExtensionPage =
    typeof sender.url === "string" &&
    sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`);
  if (sender.tab && !isExtensionPage && !CONTENT_SCRIPT_ALLOWED_TYPES.has(message.type)) {
    sendResponse({ ok: false, error: "forbidden_sender" });
    return false;
  }
  const handler = handlers[message.type];

  void (async () => {
    try {
      const result = await handler();
      sendResponse(result);
    } catch (err) {
      sendResponse({ ok: false, error: String(err) });
    }
  })();
  return true;
});
