importScripts("../shared/i18n.js", "../shared/tools.js", "../shared/modes.js");

const { STORAGE_KEYS, MAX_LOGS, cloneDefaults, normalizeSettings, normalizeStats } =
  self.WebAntigravityTools;
const {
  CONV_MODES,
  isValidConversationId,
  extractConversationInfo,
  sanitizeConversationTitle,
  normalizeConversations,
  resolveEffectivePolicy,
} = self.WebAntigravityModes;

const KEEPALIVE_ALARM = "web-antigravity-keepalive";
const AUTO_GROUPED_SESSION_KEY = "autoGroupedTabs";
const VALID_STAT_FIELDS = new Set(["approved", "skipped", "dryRunHits"]);
const VALID_LOG_ACTIONS = new Set(["approve", "skip", "dry_run"]);
const VALID_DIAG_ACTIONS = new Set(["approve", "skip", "dry_run", "ignore"]);
const VALID_BUTTON_KINDS = new Set(["always", "single"]);
const VALID_RISK_TIERS = new Set(["A", "B", "C", "unknown"]);
const CONTENT_SCRIPT_ALLOWED_TYPES = new Set(["RECORD_OUTCOME", "SYNC_TAB_META"]);
const GEMINI_URL_PATTERNS = ["https://gemini.google.com/*"];
let storageQueue = Promise.resolve();
let protectionQueue = Promise.resolve();
let autoGroupedMemory = {};
let autoGroupedLoaded = false;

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
    const stored = await chrome.storage.local.get([STORAGE_KEYS.settings, STORAGE_KEYS.stats]);
    const settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
    const stats = normalizeStats(stored[STORAGE_KEYS.stats]);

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
    if (prev && prev.title === nextTitle && prev.accountPrefix === nextPrefix && prev.url === info.url) {
      return;
    }
    conversations[info.cid] = {
      cid: info.cid,
      title: nextTitle,
      mode: prev ? prev.mode : "inherit",
      watched: prev ? prev.watched : false,
      accountPrefix: nextPrefix,
      url: info.url,
      updatedAt: new Date().toISOString(),
    };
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

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "local") return;
  if (changes[STORAGE_KEYS.settings] || changes[STORAGE_KEYS.stats]) {
    void syncBadge();
  }
  if (changes[STORAGE_KEYS.settings] || changes[STORAGE_KEYS.conversations]) {
    void syncProtectionAndAlarm();
  }
});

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
    const isGemini = Boolean(tab && typeof tab.url === "string" && tab.url.startsWith("https://gemini.google.com/"));
    if (isGemini) {
      void syncProtectionAndAlarm();
      return;
    }
    void (async () => {
      const autoGrouped = await loadAutoGroupedTabs();
      if (autoGrouped[String(tabId)]) {
        await syncProtectionAndAlarm();
      }
    })();
  });
  chrome.tabs.onRemoved.addListener(() => {
    void syncProtectionAndAlarm();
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
