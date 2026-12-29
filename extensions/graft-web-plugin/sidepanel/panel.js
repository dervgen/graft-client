(function initWebAntigravitySidePanel() {
  "use strict";

  const i18nMod = globalThis.WebAntigravityI18n;
  const toolsMod = globalThis.WebAntigravityTools;
  const modesMod = globalThis.WebAntigravityModes;

  const { resolveLocale, t, toolSummary } = i18nMod;
  const {
    TOOLS,
    VALID_TIERS,
    VALID_MODES,
    VALID_TOOL_SCOPES,
    MAX_LOGS,
    STORAGE_KEYS,
    cloneDefaults,
    normalizeSettings,
    normalizeStats,
    normalizeSyncedPluginTools,
    exportPolicyBundle,
    importPolicyBundle,
  } = toolsMod;
  const {
    CONV_MODES,
    MODE_PRESETS,
    extractGeminiTabContext,
    extractConversationInfo,
    sanitizeConversationTitle,
    normalizeConversations,
    resolveEffectivePolicy,
    isTierEnabledForMode,
  } = modesMod;

  const TAB_IDS = ["tasks", "policy", "console", "history", "settings"];

  const state = {
    activeTab: "tasks",
    settings: cloneDefaults(),
    conversations: {},
    stats: normalizeStats(null),
    logs: [],
    lastDiagnostic: null,
    consoleAuth: null,
    consoleSnapshot: null,
    syncedPluginTools: {},
    consoleStreamLive: false,
    pendingPair: null, // { baseURL, deviceCode, userCode, verifyURL }
    activeTabInfo: null, // { tabId, cid, isDraft, gemId, kind, title, url, attached, draftMode }
    toolScope: "all",
    toolFilter: "",
    historyScope: "all",
    historyAction: "all",
    historyTier: "all",
  };

  const els = {
    statusPill: document.getElementById("status-pill"),
    openWorkbenchBtn: document.getElementById("btn-open-workbench"),
    langToggleBtn: document.getElementById("btn-lang-toggle"),
    enabled: document.getElementById("opt-enabled"),
    tabBar: document.getElementById("tab-bar"),
    tabBtns: Array.from(document.querySelectorAll(".tab-btn")),
    tabPanels: TAB_IDS.reduce((acc, id) => {
      acc[id] = document.getElementById(`tab-${id}`);
      return acc;
    }, {}),

    activeConvBody: document.getElementById("active-conv-body"),
    watchedHeading: document.getElementById("watched-heading"),
    convList: document.getElementById("conv-list"),
    manualForm: document.getElementById("manual-add-form"),
    manualInput: document.getElementById("manual-conv-input"),
    manualMode: document.getElementById("manual-conv-mode"),

    globalModeGrid: document.getElementById("global-mode-grid"),
    clickMode: document.getElementById("opt-click-mode"),
    singleNonA: document.getElementById("opt-single-non-a"),
    dryRun: document.getElementById("opt-dry-run"),
    unknown: document.getElementById("opt-unknown"),
    appWideAlways: document.getElementById("opt-app-wide-always"),
    extDefaultTier: document.getElementById("opt-ext-default-tier"),
    extReadOnlyA: document.getElementById("opt-ext-readonly-a"),
    escalateUnsandboxed: document.getElementById("opt-escalate-unsandboxed"),
    delay: document.getElementById("opt-delay"),
    appNames: document.getElementById("opt-app-names"),
    tiersHeading: document.getElementById("tiers-heading"),
    scopeBtns: Array.from(document.querySelectorAll(".scope-btn")),
    toolFilter: document.getElementById("tool-filter"),
    tiersContainer: document.getElementById("tiers-container"),

    consoleStatusBadge: document.getElementById("console-status-badge"),
    consoleUnpairedView: document.getElementById("console-unpaired-view"),
    consolePairForm: document.getElementById("console-pair-form"),
    consoleUrlInput: document.getElementById("console-url-input"),
    consolePairingBox: document.getElementById("console-pairing-box"),
    consolePairCode: document.getElementById("console-pair-code"),
    btnConsoleOpenVerify: document.getElementById("btn-console-open-verify"),
    btnConsolePoll: document.getElementById("btn-console-poll"),
    btnConsoleCancelPair: document.getElementById("btn-console-cancel-pair"),
    consolePairedView: document.getElementById("console-paired-view"),
    consoleOriginText: document.getElementById("console-origin-text"),
    consoleStreamBadge: document.getElementById("console-stream-badge"),
    consoleSyncedTools: document.getElementById("console-synced-tools"),
    btnConsoleRefresh: document.getElementById("btn-console-refresh"),
    btnConsoleRotate: document.getElementById("btn-console-rotate"),
    btnConsoleDisconnect: document.getElementById("btn-console-disconnect"),
    consoleApprovalsCard: document.getElementById("console-approvals-card"),
    consoleApprovalsHeading: document.getElementById("console-approvals-heading"),
    consoleApprovalsList: document.getElementById("console-approvals-list"),
    consoleCallsCard: document.getElementById("console-calls-card"),
    consoleCallsHeading: document.getElementById("console-calls-heading"),
    consoleCallsList: document.getElementById("console-calls-list"),
    consoleAgentsCard: document.getElementById("console-agents-card"),
    consoleAgentsHeading: document.getElementById("console-agents-heading"),
    consoleAgentsList: document.getElementById("console-agents-list"),

    statApproved: document.getElementById("stat-approved"),
    statAlways: document.getElementById("stat-always"),
    statSingle: document.getElementById("stat-single"),
    statSkipped: document.getElementById("stat-skipped"),
    historyHeading: document.getElementById("history-heading"),
    dryRunCount: document.getElementById("dryrun-count"),
    filterScope: document.getElementById("filter-scope"),
    filterAction: document.getElementById("filter-action"),
    filterTier: document.getElementById("filter-tier"),
    logsList: document.getElementById("logs-list"),
    btnRescan: document.getElementById("btn-rescan"),
    btnDiag: document.getElementById("btn-diag"),
    btnClear: document.getElementById("btn-clear"),

    language: document.getElementById("opt-language"),
    keepalive: document.getElementById("opt-keepalive"),
    autoGroup: document.getElementById("opt-auto-group"),
    groupTitle: document.getElementById("opt-group-title"),
    preventDiscard: document.getElementById("opt-prevent-discard"),
    btnExportPolicy: document.getElementById("btn-export-policy"),
    importPolicyInput: document.getElementById("import-policy-input"),
    btnImportPolicy: document.getElementById("btn-import-policy"),
    btnReset: document.getElementById("btn-reset"),
    feedback: document.getElementById("feedback"),
  };

  let saveQueue = Promise.resolve();
  const armedTimers = { clear: null, reset: null, disconnect: null };
  let refreshSeq = 0;

  function disarmConfirm(btn, labelKey, timerRefName) {
    if (!btn) return;
    btn.dataset.confirmArmed = "0";
    btn.classList.remove("confirm-armed");
    btn.textContent = tr(labelKey);
    if (timerRefName === "clear" && armedTimers.clear !== null) {
      clearTimeout(armedTimers.clear);
      armedTimers.clear = null;
    }
    if (timerRefName === "reset" && armedTimers.reset !== null) {
      clearTimeout(armedTimers.reset);
      armedTimers.reset = null;
    }
    if (timerRefName === "disconnect" && armedTimers.disconnect !== null) {
      clearTimeout(armedTimers.disconnect);
      armedTimers.disconnect = null;
    }
  }

  function locale() {
    return resolveLocale(state.settings.language);
  }

  function tr(key, params) {
    return t(locale(), key, params);
  }

  function modeShortLabel(mode) {
    const map = {
      inherit: "modeInherit",
      review: "modeReview",
      ask: "modeAsk",
      auto: "modeAuto",
      turbo: "modeTurbo",
    };
    return tr(map[mode] || "modeAuto");
  }

  function modeLongLabel(mode) {
    const map = {
      review: "modeReviewLong",
      ask: "modeAskLong",
      auto: "modeAutoLong",
      turbo: "modeTurboLong",
    };
    return tr(map[mode] || "modeAutoLong");
  }

  function modeDescLabel(mode) {
    const map = {
      review: "modeReviewDesc",
      ask: "modeAskDesc",
      auto: "modeAutoDesc",
      turbo: "modeTurboDesc",
    };
    return tr(map[mode] || "modeAutoDesc");
  }

  function setFeedback(msg) {
    els.feedback.textContent = msg;
  }

  function updateSettings(mutator) {
    const run = async (prev) => {
      try {
        await prev;
      } catch (_err) {
        // Prior save error already surfaced.
      }
      // Re-read storage inside the queue so concurrent edits from other extension views never clobber each other.
      let base = normalizeSettings(state.settings);
      try {
        const fresh = await chrome.storage.local.get(STORAGE_KEYS.settings);
        if (fresh && fresh[STORAGE_KEYS.settings]) {
          base = normalizeSettings(fresh[STORAGE_KEYS.settings]);
        }
      } catch (_err) {
        // Fall back to in-memory settings if read fails transiently.
      }
      const next = normalizeSettings(mutator(base));
      try {
        await chrome.storage.local.set({ [STORAGE_KEYS.settings]: next });
        state.settings = next;
        render();
        return true;
      } catch (err) {
        setFeedback(tr("saveFailed", { error: String(err) }));
        render();
        return false;
      }
    };
    const p = run(saveQueue);
    saveQueue = p.catch(() => false);
    return p;
  }

  async function sendRuntimeMessage(payload) {
    try {
      return await chrome.runtime.sendMessage(payload);
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  function nextWatchedForMode(prevEntry, nextMode) {
    if (nextMode === "turbo") return true;
    if (prevEntry && prevEntry.mode === "turbo") return false;
    return Boolean(prevEntry && prevEntry.watched);
  }

  async function refreshActiveTabInfo() {
    const seq = ++refreshSeq;
    const prevActive = state.activeTabInfo;
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const tab = tabs && tabs[0];
      if (seq !== refreshSeq) return;
      if (!tab || typeof tab.id !== "number") {
        if (prevActive && prevActive.cid) setFeedback("");
        state.activeTabInfo = null;
        return;
      }
      const ctx = extractGeminiTabContext(tab.url || "");
      if (!ctx) {
        if (prevActive && (prevActive.cid || prevActive.isDraft)) setFeedback("");
        state.activeTabInfo = null;
        return;
      }
      let attached = false;
      let liveTitle = sanitizeConversationTitle(tab.title || "");
      try {
        const reply = await chrome.tabs.sendMessage(tab.id, { type: "GET_TAB_STATUS" });
        if (reply && reply.ok) {
          attached = true;
          if (reply.title) liveTitle = sanitizeConversationTitle(reply.title);
          else if (ctx.cid && reply.cid === ctx.cid) liveTitle = "";
        }
      } catch (_err) {
        attached = false;
      }
      let draftMode = "inherit";
      if (ctx.isDraft) {
        const draftRes = await sendRuntimeMessage({ type: "GET_DRAFT_MODE", tabId: tab.id });
        if (draftRes && draftRes.ok && typeof draftRes.mode === "string") {
          draftMode = draftRes.mode;
        }
      }
      if (seq !== refreshSeq) return;
      if (prevActive && prevActive.cid && prevActive.cid !== ctx.cid) {
        setFeedback("");
        if (liveTitle && liveTitle === prevActive.title) {
          liveTitle = "";
        }
      }
      state.activeTabInfo = {
        tabId: tab.id,
        cid: ctx.cid,
        isDraft: ctx.isDraft,
        gemId: ctx.gemId || "",
        kind: ctx.kind,
        url: ctx.url,
        title: liveTitle,
        attached,
        draftMode,
      };
    } catch (_err) {
      if (seq === refreshSeq) {
        state.activeTabInfo = null;
      }
    }
  }

  function applyStaticI18n() {
    const loc = locale();
    document.documentElement.lang = loc;
    for (const el of document.querySelectorAll("[data-i18n]")) {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = tr(key);
    }
    if (els.btnClear.dataset.confirmArmed === "1") {
      disarmConfirm(els.btnClear, "btnClear", "clear");
    }
    if (els.btnReset && els.btnReset.dataset.confirmArmed === "1") {
      disarmConfirm(els.btnReset, "btnReset", "reset");
    }
    if (els.btnConsoleDisconnect && els.btnConsoleDisconnect.dataset.confirmArmed === "1") {
      disarmConfirm(els.btnConsoleDisconnect, "btnConsoleDisconnect", "disconnect");
    }
    if (els.tabBar) els.tabBar.setAttribute("aria-label", tr("navPanelsLabel"));
    els.filterScope.setAttribute("aria-label", tr("filterScopeLabel"));
    els.filterAction.setAttribute("aria-label", tr("filterActionLabel"));
    els.filterTier.setAttribute("aria-label", tr("filterTierLabel"));
    els.langToggleBtn.textContent = tr("langToggleShort");
    if (els.openWorkbenchBtn) {
      els.openWorkbenchBtn.title = tr("openWorkbenchTitle");
    }
    els.langToggleBtn.title = tr("langToggleTitle");
    els.manualInput.placeholder = tr("manualInputPlaceholder");
    els.toolFilter.placeholder = tr("toolFilterPlaceholder");
    if (els.consoleUrlInput) els.consoleUrlInput.placeholder = tr("consoleUrlPlaceholder");
    if (els.importPolicyInput) els.importPolicyInput.placeholder = tr("importPolicyPlaceholder");
    els.tiersHeading.textContent = tr("tiersHeading", { count: TOOLS.length });
    els.historyHeading.textContent = tr("historyHeading", { max: MAX_LOGS });
    for (const opt of els.manualMode.options) {
      opt.textContent = modeLongLabel(opt.value);
    }
  }

  function renderHeader() {
    els.enabled.checked = state.settings.enabled;
    els.statusPill.className = "pill";
    if (!state.settings.enabled) {
      els.statusPill.textContent = tr("statusOff");
      els.statusPill.classList.add("pill-off");
    } else if (state.settings.dryRun) {
      els.statusPill.textContent = tr("statusDry");
      els.statusPill.classList.add("pill-dry");
    } else {
      els.statusPill.textContent = tr("statusOn");
      els.statusPill.classList.add("pill-on");
    }
  }

  function switchTab(nextTab) {
    if (!TAB_IDS.includes(nextTab)) return;
    state.activeTab = nextTab;
    for (const btn of els.tabBtns) {
      const active = btn.dataset.tab === nextTab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
      btn.tabIndex = active ? 0 : -1;
    }
    for (const id of TAB_IDS) {
      els.tabPanels[id].hidden = id !== nextTab;
    }
  }

  function createModeButtonClass(mode, isActive, baseClass) {
    if (!isActive) return baseClass;
    if (mode === "turbo") return `${baseClass} active active-turbo`;
    if (mode === "review") return `${baseClass} active active-review`;
    return `${baseClass} active`;
  }

  const panelCtx = {
    i18nMod,
    TAB_IDS,
    state,
    els,
    armedTimers,
    toolSummary,
    TOOLS,
    VALID_TIERS,
    VALID_MODES,
    VALID_TOOL_SCOPES,
    MAX_LOGS,
    STORAGE_KEYS,
    cloneDefaults,
    normalizeSettings,
    normalizeStats,
    exportPolicyBundle,
    importPolicyBundle,
    CONV_MODES,
    MODE_PRESETS,
    extractConversationInfo,
    sanitizeConversationTitle,
    resolveEffectivePolicy,
    isTierEnabledForMode,
    disarmConfirm,
    locale,
    tr,
    modeShortLabel,
    modeLongLabel,
    modeDescLabel,
    setFeedback,
    updateSettings,
    sendRuntimeMessage,
    nextWatchedForMode,
    refreshActiveTabInfo,
    switchTab,
    createModeButtonClass,
    queryActiveTab,
  };
  const { renderActiveConversation, renderConversationsList } =
    globalThis.GraftSidePanelRenderTasks.create(panelCtx);
  const { renderPolicy, renderTiers, renderHistory, renderSettings, renderConsole } =
    globalThis.GraftSidePanelRenderPolicy.create(panelCtx);
  Object.assign(panelCtx, {
    render,
    renderActiveConversation,
    renderConversationsList,
    renderPolicy,
    renderTiers,
    renderHistory,
    renderSettings,
    renderConsole,
  });

  function bindEvents() {
    globalThis.GraftSidePanelEvents.bind(panelCtx);
  }

  function render() {
    applyStaticI18n();
    renderHeader();
    renderActiveConversation();
    renderConversationsList();
    renderPolicy();
    renderConsole();
    renderHistory();
    renderSettings();
  }

  async function queryActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    const tab = tabs && tabs[0];
    return tab && typeof tab.id === "number" ? tab : null;
  }

  async function init() {
    try {
      const stored = await chrome.storage.local.get([
        STORAGE_KEYS.settings,
        STORAGE_KEYS.conversations,
        STORAGE_KEYS.stats,
        STORAGE_KEYS.logs,
        STORAGE_KEYS.lastDiagnostic,
        STORAGE_KEYS.consoleAuth,
        STORAGE_KEYS.consoleSnapshot,
        STORAGE_KEYS.syncedPluginTools,
      ]);
      state.settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
      state.conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
      state.stats = normalizeStats(stored[STORAGE_KEYS.stats]);
      state.logs = Array.isArray(stored[STORAGE_KEYS.logs]) ? stored[STORAGE_KEYS.logs] : [];
      state.lastDiagnostic = stored[STORAGE_KEYS.lastDiagnostic] || null;
      state.consoleAuth = stored[STORAGE_KEYS.consoleAuth] || null;
      state.consoleSnapshot = stored[STORAGE_KEYS.consoleSnapshot] || null;
      state.syncedPluginTools = normalizeSyncedPluginTools(stored[STORAGE_KEYS.syncedPluginTools]);
    } catch (err) {
      setFeedback(tr("loadFailed", { error: String(err) }));
    }

    if (chrome.runtime && typeof chrome.runtime.connect === "function") {
      try {
        const port = chrome.runtime.connect({ name: "graft-sidepanel-console" });
        if (port && port.onMessage && typeof port.onMessage.addListener === "function") {
          port.onMessage.addListener((msg) => {
            if (msg && msg.type === "CONSOLE_STREAM_STATE") {
              state.consoleStreamLive = msg.live === true;
              renderConsole();
            }
          });
        }
      } catch (_err) {
        // Port unavailable in minimal unit test environments.
      }
    }

    await refreshActiveTabInfo();

    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== "local") return;
      let settingsChanged = false;
      let convsChanged = false;
      let historyChanged = false;
      let consoleChanged = false;
      if (changes[STORAGE_KEYS.settings]) {
        state.settings = normalizeSettings(changes[STORAGE_KEYS.settings].newValue);
        settingsChanged = true;
      }
      if (changes[STORAGE_KEYS.conversations]) {
        state.conversations = normalizeConversations(changes[STORAGE_KEYS.conversations].newValue);
        convsChanged = true;
      }
      if (changes[STORAGE_KEYS.stats]) {
        state.stats = normalizeStats(changes[STORAGE_KEYS.stats].newValue);
        historyChanged = true;
      }
      if (changes[STORAGE_KEYS.logs]) {
        const nextLogs = changes[STORAGE_KEYS.logs].newValue;
        state.logs = Array.isArray(nextLogs) ? nextLogs : [];
        historyChanged = true;
      }
      if (changes[STORAGE_KEYS.lastDiagnostic]) {
        state.lastDiagnostic = changes[STORAGE_KEYS.lastDiagnostic].newValue || null;
      }
      if (changes[STORAGE_KEYS.consoleAuth]) {
        state.consoleAuth = changes[STORAGE_KEYS.consoleAuth].newValue || null;
        consoleChanged = true;
      }
      if (changes[STORAGE_KEYS.consoleSnapshot]) {
        state.consoleSnapshot = changes[STORAGE_KEYS.consoleSnapshot].newValue || null;
        consoleChanged = true;
      }
      if (changes[STORAGE_KEYS.syncedPluginTools]) {
        state.syncedPluginTools = normalizeSyncedPluginTools(changes[STORAGE_KEYS.syncedPluginTools].newValue);
        consoleChanged = true;
      }
      if (settingsChanged) {
        render();
      } else {
        if (convsChanged) {
          renderActiveConversation();
          renderConversationsList();
        }
        if (consoleChanged) {
          renderConsole();
        }
        if (historyChanged) {
          renderHistory();
        }
      }
    });

    if (chrome.windows && chrome.windows.onFocusChanged) {
      chrome.windows.onFocusChanged.addListener((windowId) => {
        if (windowId === chrome.windows.WINDOW_ID_NONE) return;
        void (async () => {
          await refreshActiveTabInfo();
          renderActiveConversation();
          renderHistory();
        })();
      });
    }

    if (chrome.tabs) {
      chrome.tabs.onActivated.addListener(() => {
        void (async () => {
          await refreshActiveTabInfo();
          renderActiveConversation();
          renderHistory();
        })();
      });
      chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
        if (changeInfo.url || changeInfo.title || changeInfo.status === "complete") {
          if (!state.activeTabInfo || state.activeTabInfo.tabId === tabId) {
            void (async () => {
              await refreshActiveTabInfo();
              renderActiveConversation();
              renderHistory();
            })();
          }
        }
      });
      if (chrome.tabs.onRemoved) {
        chrome.tabs.onRemoved.addListener((tabId) => {
          if (state.activeTabInfo && state.activeTabInfo.tabId === tabId) {
            void (async () => {
              await refreshActiveTabInfo();
              renderActiveConversation();
              renderHistory();
            })();
          }
        });
      }
    }

    bindEvents();
    render();
  }

  void init();
})();
