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
  let clearArmedTimer = null;
  let resetArmedTimer = null;
  let disconnectArmedTimer = null;
  let refreshSeq = 0;

  function disarmConfirm(btn, labelKey, timerRefName) {
    if (!btn) return;
    btn.dataset.confirmArmed = "0";
    btn.classList.remove("confirm-armed");
    btn.textContent = tr(labelKey);
    if (timerRefName === "clear" && clearArmedTimer !== null) {
      clearTimeout(clearArmedTimer);
      clearArmedTimer = null;
    }
    if (timerRefName === "reset" && resetArmedTimer !== null) {
      clearTimeout(resetArmedTimer);
      resetArmedTimer = null;
    }
    if (timerRefName === "disconnect" && disconnectArmedTimer !== null) {
      clearTimeout(disconnectArmedTimer);
      disconnectArmedTimer = null;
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

  function renderActiveConversation() {
    els.activeConvBody.replaceChildren();
    const active = state.activeTabInfo;
    if (!active) {
      const empty = document.createElement("p");
      empty.className = "conv-title muted";
      empty.textContent = tr("noActiveGeminiTab");
      const hint = document.createElement("p");
      hint.className = "hint";
      hint.textContent = tr("noActiveGeminiHint");
      els.activeConvBody.append(empty, hint);
      return;
    }

    if (active.isDraft) {
      const draftPolicy = resolveEffectivePolicy(state.settings, "", state.conversations, {
        isDraft: true,
        draftMode: active.draftMode,
      });
      const titleEl = document.createElement("div");
      titleEl.className = "conv-title";
      titleEl.textContent = tr("draftConvTitle");

      const meta = document.createElement("div");
      meta.className = "conv-meta";
      if (active.gemId) {
        const gemSpan = document.createElement("span");
        gemSpan.className = "badge-mode";
        gemSpan.textContent = `${tr("gemBadge")}: ${active.gemId.slice(0, 12)}`;
        meta.append(gemSpan);
      }
      const attachSpan = document.createElement("span");
      attachSpan.className = active.attached ? "badge-ok" : "badge-warn";
      attachSpan.textContent = active.attached ? tr("convAttachReady") : tr("convAttachMissing");
      meta.append(attachSpan);

      const modeRow = document.createElement("div");
      modeRow.className = "conv-mode-row";
      const modeLabel = document.createElement("div");
      modeLabel.className = "muted";
      modeLabel.textContent = tr("draftPresetLabel");
      const scopeBadge = document.createElement("span");
      scopeBadge.className = draftPolicy.isOverride ? "badge-override" : "badge-inherit";
      scopeBadge.textContent = draftPolicy.isOverride ? tr("convScopeOverride") : tr("convScopeGlobal");
      modeRow.append(modeLabel, scopeBadge);

      const seg = document.createElement("div");
      seg.className = "segmented";
      for (const mode of VALID_MODES) {
        const btn = document.createElement("button");
        btn.type = "button";
        const isSelected = draftPolicy.mode === mode;
        btn.className = createModeButtonClass(mode, isSelected, "seg-btn");
        btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
        btn.textContent = modeShortLabel(mode);
        btn.addEventListener("click", async () => {
          const res = await sendRuntimeMessage({
            type: "SET_DRAFT_MODE",
            tabId: active.tabId,
            mode,
          });
          if (res && res.ok) {
            state.activeTabInfo = { ...active, draftMode: mode };
            renderActiveConversation();
            setFeedback(tr("draftPresetSaved", { mode: modeShortLabel(mode) }));
          } else {
            setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
          }
        });
        seg.append(btn);
      }

      const hint = document.createElement("p");
      hint.className = "hint";
      hint.textContent = tr("draftConvHint");

      els.activeConvBody.append(titleEl, meta, modeRow, seg, hint);
      return;
    }

    const stored = state.conversations[active.cid];
    const policy = resolveEffectivePolicy(state.settings, active.cid, state.conversations);

    const titleEl = document.createElement("div");
    titleEl.className = "conv-title";
    titleEl.textContent = active.title || (stored && stored.title) || tr("convUntitled");

    const meta = document.createElement("div");
    meta.className = "conv-meta";
    const cidSpan = document.createElement("span");
    cidSpan.className = "mono";
    cidSpan.textContent = active.cid.slice(0, 16);
    if (active.gemId || (stored && stored.gemId)) {
      const gemSpan = document.createElement("span");
      gemSpan.className = "badge-mode";
      gemSpan.textContent = tr("gemBadge");
      meta.append(gemSpan);
    }
    const attachSpan = document.createElement("span");
    attachSpan.className = active.attached ? "badge-ok" : "badge-warn";
    attachSpan.textContent = active.attached ? tr("convAttachReady") : tr("convAttachMissing");
    meta.append(cidSpan, attachSpan);

    if (policy.watched) {
      const watchBadge = document.createElement("span");
      watchBadge.className = "badge-turbo";
      watchBadge.textContent = tr("watchedBadge");
      meta.append(watchBadge);
    }

    const modeRow = document.createElement("div");
    modeRow.className = "conv-mode-row";
    const modeLabel = document.createElement("div");
    modeLabel.className = "muted";
    modeLabel.textContent = tr("convModeLabel");
    const modeMeta = document.createElement("div");
    modeMeta.className = "conv-mode-meta";
    const scopeBadge = document.createElement("span");
    scopeBadge.className = policy.isOverride ? "badge-override" : "badge-inherit";
    scopeBadge.textContent = policy.isOverride ? tr("convScopeOverride") : tr("convScopeGlobal");
    modeMeta.append(scopeBadge);
    if (policy.isOverride) {
      const resetGlobalBtn = document.createElement("button");
      resetGlobalBtn.type = "button";
      resetGlobalBtn.className = "link-btn";
      resetGlobalBtn.textContent = tr("convResetGlobalBtn");
      resetGlobalBtn.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({
          type: "SET_CONVERSATION_MODE",
          cid: active.cid,
          url: active.url,
          title: active.title || (stored && stored.title) || "",
          mode: "inherit",
          watched: nextWatchedForMode(stored, "inherit"),
        });
        if (res && res.ok) {
          setFeedback(
            tr("convModeResetGlobal", {
              cid: active.cid.slice(0, 8),
              mode: modeShortLabel(state.settings.defaultMode),
            }),
          );
        } else {
          setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
        }
      });
      modeMeta.append(resetGlobalBtn);
    }
    modeRow.append(modeLabel, modeMeta);

    const seg = document.createElement("div");
    seg.className = "segmented";
    for (const mode of VALID_MODES) {
      const btn = document.createElement("button");
      btn.type = "button";
      const isSelected = policy.mode === mode;
      btn.className = createModeButtonClass(mode, isSelected, "seg-btn");
      btn.setAttribute("aria-pressed", isSelected ? "true" : "false");
      btn.textContent = modeShortLabel(mode);
      btn.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({
          type: "SET_CONVERSATION_MODE",
          cid: active.cid,
          url: active.url,
          title: active.title || (stored && stored.title) || "",
          mode,
          watched: nextWatchedForMode(stored, mode),
        });
        if (res && res.ok) {
          setFeedback(tr("convModeSaved", { cid: active.cid.slice(0, 8), mode: modeShortLabel(mode) }));
        } else {
          setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
        }
      });
      seg.append(btn);
    }

    const actions = document.createElement("div");
    actions.className = "conv-actions";

    const watchLabel = document.createElement("label");
    watchLabel.className = "check-row";
    const watchCb = document.createElement("input");
    watchCb.type = "checkbox";
    const isAutoWatchedByTurbo = policy.mode === "turbo";
    watchCb.checked = policy.watched;
    watchCb.disabled = isAutoWatchedByTurbo;
    watchCb.addEventListener("change", async () => {
      const wantWatched = watchCb.checked;
      const res = await sendRuntimeMessage({
        type: "SET_CONVERSATION_MODE",
        cid: active.cid,
        url: active.url,
        title: active.title || (stored && stored.title) || "",
        mode: stored ? stored.mode : "inherit",
        watched: wantWatched,
      });
      if (!res || !res.ok) {
        watchCb.checked = !wantWatched;
        setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
      }
    });
    const watchText = document.createElement("span");
    watchText.textContent = tr("watchToggle");
    watchLabel.append(watchCb, watchText);

    const groupBtn = document.createElement("button");
    groupBtn.type = "button";
    groupBtn.className = "small-btn";
    groupBtn.textContent = tr("groupNowBtn");
    groupBtn.addEventListener("click", async () => {
      const res = await sendRuntimeMessage({ type: "GROUP_TAB_NOW", tabId: active.tabId });
      if (res && res.ok) {
        setFeedback(tr("tabGroupedOk", { title: res.title || state.settings.tabGroupTitle }));
      } else {
        setFeedback(tr("tabGroupFailed", { error: (res && res.error) || "error" }));
      }
    });

    actions.append(watchLabel, groupBtn);
    els.activeConvBody.append(titleEl, meta, modeRow, seg, actions);
  }

  function renderConversationsList() {
    const entries = Object.values(state.conversations).sort((a, b) => {
      const aPin = a.watched || a.mode !== "inherit" ? 1 : 0;
      const bPin = b.watched || b.mode !== "inherit" ? 1 : 0;
      if (aPin !== bPin) return bPin - aPin;
      return String(b.updatedAt || "").localeCompare(String(a.updatedAt || ""));
    });
    els.watchedHeading.textContent = tr("watchedListHeading", { count: entries.length });
    els.convList.replaceChildren();

    if (entries.length === 0) {
      const empty = document.createElement("li");
      empty.className = "muted";
      empty.textContent = tr("watchedListEmpty");
      els.convList.append(empty);
      return;
    }

    for (const entry of entries) {
      const policy = resolveEffectivePolicy(state.settings, entry.cid, state.conversations);
      const li = document.createElement("li");
      li.className = "conv-item";

      const top = document.createElement("div");
      top.className = "conv-item-top";
      const titleSpan = document.createElement("span");
      titleSpan.className = "conv-item-title";
      titleSpan.textContent = entry.title || `${tr("convUntitled")} (${entry.cid.slice(0, 8)})`;
      titleSpan.title = `${entry.title || entry.cid}\n${entry.url}`;

      const badge = document.createElement("span");
      badge.className =
        policy.mode === "turbo"
          ? "badge-turbo"
          : policy.mode === "review"
            ? "badge-review"
            : policy.isOverride
              ? "badge-mode"
              : "badge-inherit";
      badge.textContent = policy.isOverride
        ? modeShortLabel(policy.mode)
        : `${modeShortLabel(policy.mode)} · ${tr("convScopeGlobal")}`;
      top.append(titleSpan, badge);

      const controls = document.createElement("div");
      controls.className = "conv-item-controls";

      const modeSelect = document.createElement("select");
      modeSelect.setAttribute("aria-label", `${entry.title || entry.cid.slice(0, 8)} — ${tr("convModeLabel")}`);
      for (const m of CONV_MODES) {
        const opt = document.createElement("option");
        opt.value = m;
        opt.textContent = modeShortLabel(m);
        opt.selected = entry.mode === m;
        modeSelect.append(opt);
      }
      modeSelect.addEventListener("change", async () => {
        const nextMode = modeSelect.value;
        const res = await sendRuntimeMessage({
          type: "SET_CONVERSATION_MODE",
          cid: entry.cid,
          url: entry.url,
          title: entry.title,
          mode: nextMode,
          watched: nextWatchedForMode(entry, nextMode),
        });
        if (res && res.ok) {
          setFeedback(tr("convModeSaved", { cid: entry.cid.slice(0, 8), mode: modeShortLabel(nextMode) }));
        } else {
          modeSelect.value = entry.mode;
          setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
        }
      });

      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "small-btn";
      openBtn.textContent = tr("openTabBtn");
      openBtn.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({
          type: "FOCUS_OR_OPEN_CONVERSATION",
          cid: entry.cid,
          url: entry.url,
        });
        if (res && res.ok) {
          setFeedback(tr("tabOpenedOk", { cid: entry.cid.slice(0, 8) }));
        } else {
          setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
        }
      });

      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "small-btn danger-link";
      rmBtn.textContent = tr("unwatchBtn");
      rmBtn.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({
          type: "REMOVE_CONVERSATION",
          cid: entry.cid,
          ungroup: true,
        });
        if (res && res.ok) {
          setFeedback(tr("convRemoved", { cid: entry.cid.slice(0, 8) }));
        } else {
          setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
        }
      });

      controls.append(modeSelect, openBtn, rmBtn);
      li.append(top, controls);
      els.convList.append(li);
    }
  }

  function renderPolicy() {
    els.globalModeGrid.replaceChildren();
    for (const mode of VALID_MODES) {
      const card = document.createElement("button");
      card.type = "button";
      const isSelected = state.settings.defaultMode === mode;
      card.className = createModeButtonClass(mode, isSelected, "mode-card");
      card.setAttribute("aria-pressed", isSelected ? "true" : "false");
      const strong = document.createElement("strong");
      strong.textContent = modeLongLabel(mode);
      const desc = document.createElement("span");
      desc.textContent = modeDescLabel(mode);
      card.append(strong, desc);
      card.addEventListener("click", async () => {
        if (await updateSettings((cur) => ({ ...cur, defaultMode: mode }))) {
          setFeedback(tr("modeDefaultSaved", { mode: modeLongLabel(mode) }));
        }
      });
      els.globalModeGrid.append(card);
    }

    els.clickMode.value = state.settings.clickMode;
    els.singleNonA.checked = state.settings.singleAllowForNonA;
    els.dryRun.checked = state.settings.dryRun;
    els.unknown.checked = state.settings.allowUnknownTools;
    if (els.appWideAlways) els.appWideAlways.checked = state.settings.allowAppWideAlways;
    if (els.extDefaultTier) els.extDefaultTier.value = state.settings.extDefaultTier;
    if (els.extReadOnlyA) els.extReadOnlyA.checked = state.settings.extReadOnlyAsTierA;
    if (els.escalateUnsandboxed) els.escalateUnsandboxed.checked = state.settings.escalateUnsandboxedExec;
    for (const btn of els.scopeBtns) {
      btn.classList.toggle("active", btn.dataset.scope === state.toolScope);
    }
    if (document.activeElement !== els.delay) {
      els.delay.value = String(state.settings.clickDelayMs);
    }
    if (document.activeElement !== els.appNames) {
      els.appNames.value = state.settings.appNames.join(", ");
    }

    renderTiers();
  }

  function renderTiers() {
    const openState = new Map();
    for (const d of els.tiersContainer.querySelectorAll("details[data-tier]")) {
      openState.set(d.dataset.tier, d.open);
    }
    const activeEl = document.activeElement;
    const focusedKey =
      activeEl && els.tiersContainer.contains(activeEl) && activeEl.dataset
        ? activeEl.dataset.focusKey || ""
        : "";

    const loc = locale();
    const filter = state.toolFilter.trim().toLowerCase();
    const tierMeta = {
      A: { label: tr("tierALabel"), desc: tr("tierADesc") },
      B: { label: tr("tierBLabel"), desc: tr("tierBDesc") },
      C: { label: tr("tierCLabel"), desc: tr("tierCDesc") },
    };

    els.tiersContainer.replaceChildren();
    let totalRendered = 0;

    const scopedTools =
      state.toolScope === "all"
        ? TOOLS
        : TOOLS.filter((tool) => tool.scope === state.toolScope);

    for (const tier of VALID_TIERS) {
      const meta = tierMeta[tier];
      const allTierTools = scopedTools.filter((tool) => tool.tier === tier);
      const tierTools = filter
        ? allTierTools.filter((tool) => {
            const sum = toolSummary(loc, tool).toLowerCase();
            return (
              tool.name.toLowerCase().includes(filter) ||
              tool.title.toLowerCase().includes(filter) ||
              sum.includes(filter)
            );
          })
        : allTierTools;

      if ((filter || state.toolScope !== "all") && tierTools.length === 0) continue;
      totalRendered += tierTools.length;

      const tierEnabled = isTierEnabledForMode(state.settings, state.settings.defaultMode, tier);

      const box = document.createElement("div");
      box.className = "tier-box";

      const header = document.createElement("div");
      header.className = "tier-header";

      const toggleLabel = document.createElement("label");
      toggleLabel.className = "tier-toggle";
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.dataset.focusKey = `tier:${tier}`;
      checkbox.checked = tierEnabled;
      checkbox.disabled = state.settings.defaultMode === "review";
      checkbox.addEventListener("change", async () => {
        const checked = checkbox.checked;
        const ok = await updateSettings((cur) => {
          const preset = MODE_PRESETS[cur.defaultMode] || MODE_PRESETS.auto;
          const nextTierOverrides = { ...cur.tierOverrides };
          if (checked === preset.tiers[tier]) {
            delete nextTierOverrides[tier];
          } else {
            nextTierOverrides[tier] = checked;
          }
          return { ...cur, tierOverrides: nextTierOverrides };
        });
        if (ok) {
          setFeedback(tr("tierToggled", { tier, state: checked ? tr("stateAuto") : tr("stateManual") }));
        }
      });

      const textWrap = document.createElement("span");
      const titleRow = document.createElement("span");
      titleRow.className = "tier-title-row";
      const title = document.createElement("span");
      title.className = "tier-title";
      title.textContent = meta.label;
      const countBadge = document.createElement("span");
      countBadge.className = "tier-count";
      countBadge.textContent = String(allTierTools.length);
      titleRow.append(title, countBadge);
      if (Object.hasOwn(state.settings.tierOverrides, tier)) {
        const overrideBadge = document.createElement("span");
        overrideBadge.className = "tool-override";
        overrideBadge.textContent = tr("tierOverrideTag");
        overrideBadge.title = tr("tierOverrideHint");
        titleRow.append(overrideBadge);
      }
      const desc = document.createElement("span");
      desc.className = "tier-desc";
      desc.textContent = meta.desc;
      textWrap.append(titleRow, desc);
      toggleLabel.append(checkbox, textWrap);

      const tag = document.createElement("span");
      tag.className = tier === "C" ? "tier-tag tier-tag-c" : "tier-tag";
      tag.textContent = tierEnabled ? tr("tierStatusAuto") : tr("tierStatusManual");
      header.append(toggleLabel, tag);
      box.append(header);

      const details = document.createElement("details");
      details.className = "tier-details";
      details.dataset.tier = tier;
      details.open = filter ? true : openState.has(tier) ? openState.get(tier) : tier === "C";

      const summary = document.createElement("summary");
      const overrideCount = allTierTools.filter((tool) =>
        Object.prototype.hasOwnProperty.call(state.settings.toolOverrides, tool.name),
      ).length;
      summary.textContent =
        overrideCount > 0
          ? tr("tierExpandOverride", { count: overrideCount })
          : tr("tierExpand");
      details.append(summary);

      const grid = document.createElement("div");
      grid.className = "tool-grid";

      for (const tool of tierTools) {
        const hasOverride = Object.prototype.hasOwnProperty.call(state.settings.toolOverrides, tool.name);
        const effective =
          state.settings.defaultMode === "review"
            ? false
            : hasOverride
              ? state.settings.toolOverrides[tool.name]
              : tierEnabled;

        const row = document.createElement("label");
        row.className = "tool-item";
        row.title = `${tool.title} — ${toolSummary(loc, tool)}`;

        const cb = document.createElement("input");
        cb.type = "checkbox";
        cb.dataset.focusKey = `tool:${tool.name}`;
        cb.checked = effective;
        cb.disabled = state.settings.defaultMode === "review";
        cb.addEventListener("change", async () => {
          const checked = cb.checked;
          const ok = await updateSettings((cur) => {
            const overrides = { ...cur.toolOverrides };
            const baseEnabled = isTierEnabledForMode(cur, cur.defaultMode, tier);
            if (checked === baseEnabled) {
              delete overrides[tool.name];
            } else {
              overrides[tool.name] = checked;
            }
            return { ...cur, toolOverrides: overrides };
          });
          if (ok) {
            setFeedback(
              tr("toolToggled", {
                tool: tool.name,
                state: checked ? tr("stateAuto") : tr("stateManual"),
              }),
            );
          }
        });

        const textCol = document.createElement("span");
        textCol.className = "tool-text";
        const nameSpan = document.createElement("span");
        nameSpan.className = "tool-name";
        nameSpan.textContent = tool.name;
        const sumSpan = document.createElement("span");
        sumSpan.className = "tool-summary";
        sumSpan.textContent = toolSummary(loc, tool);
        textCol.append(nameSpan, sumSpan);

        row.append(cb, textCol);
        if (hasOverride) {
          const badge = document.createElement("span");
          badge.className = "tool-override";
          badge.textContent = tr("tierOverrideTag");
          row.append(badge);
        }
        grid.append(row);
      }

      details.append(grid);
      box.append(details);
      els.tiersContainer.append(box);
    }

    if (totalRendered === 0 && filter) {
      const empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = tr("noToolsMatchFilter");
      els.tiersContainer.append(empty);
    }

    if (focusedKey) {
      const target =
        typeof CSS !== "undefined" && typeof CSS.escape === "function"
          ? els.tiersContainer.querySelector(`[data-focus-key="${CSS.escape(focusedKey)}"]`)
          : Array.from(els.tiersContainer.querySelectorAll("[data-focus-key]")).find(
              (el) => el.dataset && el.dataset.focusKey === focusedKey,
            );
      if (target && typeof target.focus === "function") target.focus();
    }
  }

  function formatTime(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function renderHistory() {
    els.statApproved.textContent = String(state.stats.approved);
    els.statAlways.textContent = String(state.stats.alwaysAllowed);
    els.statSingle.textContent = String(state.stats.singleAllowed);
    els.statSkipped.textContent = String(state.stats.skipped);
    els.dryRunCount.textContent =
      state.stats.dryRunHits > 0 ? tr("dryRunStat", { count: state.stats.dryRunHits }) : "";

    const activeCid = state.activeTabInfo ? state.activeTabInfo.cid : "";
    const filtered = state.logs.filter((entry) => {
      if (state.historyScope === "current" && (!activeCid || entry.cid !== activeCid)) return false;
      if (state.historyAction !== "all" && entry.action !== state.historyAction) return false;
      if (state.historyTier !== "all" && (entry.riskTier || "unknown") !== state.historyTier) return false;
      return true;
    });

    els.logsList.replaceChildren();
    if (filtered.length === 0) {
      const empty = document.createElement("li");
      empty.className = "muted";
      empty.textContent = tr("historyEmpty");
      els.logsList.append(empty);
      return;
    }

    for (const entry of filtered) {
      const item = document.createElement("li");
      item.className = `log-item kind-${entry.action || "skip"}`;

      const top = document.createElement("div");
      top.className = "log-top";

      const actionLabel = document.createElement("span");
      actionLabel.className = `log-${entry.action || "skip"}`;
      if (entry.action === "approve") {
        actionLabel.textContent =
          entry.buttonKind === "always" ? tr("actionApproveAlways") : tr("actionApproveSingle");
      } else if (entry.action === "dry_run") {
        actionLabel.textContent =
          entry.buttonKind === "always" ? tr("actionDryAlways") : tr("actionDrySingle");
      } else {
        actionLabel.textContent = tr("actionSkip");
      }

      const ts = document.createElement("span");
      ts.className = "muted";
      const modeTag = entry.mode ? `${modeShortLabel(entry.mode)} · ` : "";
      ts.textContent = `${modeTag}${formatTime(entry.ts)}`;
      top.append(actionLabel, ts);

      const meta = document.createElement("div");
      meta.className = "log-meta";
      const toolsText =
        Array.isArray(entry.tools) && entry.tools.length > 0
          ? entry.tools.join(", ")
          : tr("unknownToolName");
      const tierText = entry.riskTier ? `[${entry.riskTier}] ` : "";
      const reasonKey = `reason_${entry.reason || "skipped"}`;
      const hasReasonText =
        Object.hasOwn(i18nMod.MESSAGES[locale()] || {}, reasonKey) ||
        Object.hasOwn(i18nMod.MESSAGES.en, reasonKey);
      const reasonText = hasReasonText ? tr(reasonKey) : entry.reason || tr("reason_skipped");
      const extra =
        entry.action === "skip"
          ? ` — ${reasonText}${entry.blockedTool ? ` (${entry.blockedTool})` : ""}`
          : entry.buttonText
            ? ` — ${tr("buttonPrefix", { label: entry.buttonText })}`
            : "";
      const convSuffix = entry.convTitle
        ? ` · ${entry.convTitle}`
        : entry.cid
          ? ` · ${entry.cid.slice(0, 8)}`
          : "";
      meta.textContent = `${tierText}${toolsText}${extra}${convSuffix}`;

      item.append(top, meta);
      els.logsList.append(item);
    }
  }

  function renderSettings() {
    els.language.value = state.settings.language;
    els.keepalive.checked = state.settings.backgroundKeepalive;
    els.autoGroup.checked = state.settings.autoTabGroup;
    if (document.activeElement !== els.groupTitle) {
      els.groupTitle.value = state.settings.tabGroupTitle;
    }
    els.preventDiscard.checked = state.settings.preventTabDiscard;
  }

  function renderConsole() {
    if (!els.consoleStatusBadge || !els.consoleUnpairedView || !els.consolePairedView) return;
    const isPaired = Boolean(state.consoleAuth && state.consoleAuth.baseURL && state.consoleAuth.token);
    els.consoleStatusBadge.className = isPaired ? "badge-override" : "badge-inherit";
    els.consoleStatusBadge.textContent = isPaired
      ? tr("consolePairedBadge")
      : tr("consoleDisconnectedBadge");
    els.consoleUnpairedView.hidden = isPaired;
    els.consolePairedView.hidden = !isPaired;

    if (!isPaired) {
      if (els.consolePairingBox) {
        els.consolePairingBox.hidden = !state.pendingPair;
        if (state.pendingPair && els.consolePairCode) {
          els.consolePairCode.textContent = state.pendingPair.userCode || "";
        }
      }
      if (els.consoleApprovalsCard) els.consoleApprovalsCard.hidden = true;
      if (els.consoleCallsCard) els.consoleCallsCard.hidden = true;
      if (els.consoleAgentsCard) els.consoleAgentsCard.hidden = true;
      return;
    }

    if (els.consoleOriginText) els.consoleOriginText.textContent = state.consoleAuth.baseURL;
    if (els.consoleStreamBadge) {
      els.consoleStreamBadge.className = state.consoleStreamLive ? "badge-ok" : "badge-inherit";
      els.consoleStreamBadge.textContent = state.consoleStreamLive
        ? tr("consoleStreamLive")
        : tr("consoleStreamIdle");
    }
    const syncedCount = Object.keys(state.syncedPluginTools || {}).length;
    if (els.consoleSyncedTools) {
      els.consoleSyncedTools.textContent = tr("consoleSyncedToolsInfo", { count: syncedCount });
    }

    const snap = state.consoleSnapshot || {};
    const approvals = Array.isArray(snap.pending_approvals) ? snap.pending_approvals : [];
    const calls = Array.isArray(snap.active_calls) ? snap.active_calls : [];
    const agents = Array.isArray(snap.agents) ? snap.agents : [];

    if (els.consoleApprovalsCard && els.consoleApprovalsList && els.consoleApprovalsHeading) {
      els.consoleApprovalsCard.hidden = false;
      els.consoleApprovalsHeading.textContent = tr("consoleApprovalsHeading", { count: approvals.length });
      els.consoleApprovalsList.replaceChildren();
      if (approvals.length === 0) {
        const empty = document.createElement("li");
        empty.className = "muted";
        empty.textContent = tr("consoleApprovalsEmpty");
        els.consoleApprovalsList.append(empty);
      } else {
        for (const apr of approvals) {
          const li = document.createElement("li");
          li.className = "conv-item";
          const top = document.createElement("div");
          top.className = "conv-item-top";
          const title = document.createElement("span");
          title.className = "conv-item-title mono";
          title.textContent = `[${apr.risk_tier || "C"}] ${apr.tool || apr.approval_id}`;
          const badge = document.createElement("span");
          badge.className = "badge-review";
          badge.textContent = apr.approval_id.slice(0, 12);
          top.append(title, badge);
          const ctrls = document.createElement("div");
          ctrls.className = "actions";
          const allowBtn = document.createElement("button");
          allowBtn.type = "button";
          allowBtn.className = "small-btn primary-btn";
          allowBtn.textContent = tr("btnApproveTicket");
          allowBtn.addEventListener("click", async () => {
            const res = await sendRuntimeMessage({
              type: "CONSOLE_DECIDE_APPROVAL",
              approvalId: apr.approval_id,
              decision: "allow",
            });
            setFeedback(
              res && res.ok
                ? tr("consoleActionOk")
                : tr("consoleActionFailed", { error: (res && res.error) || "error" }),
            );
          });
          const denyBtn = document.createElement("button");
          denyBtn.type = "button";
          denyBtn.className = "small-btn danger-link";
          denyBtn.textContent = tr("btnDenyTicket");
          denyBtn.addEventListener("click", async () => {
            const res = await sendRuntimeMessage({
              type: "CONSOLE_DECIDE_APPROVAL",
              approvalId: apr.approval_id,
              decision: "deny",
            });
            setFeedback(
              res && res.ok
                ? tr("consoleActionOk")
                : tr("consoleActionFailed", { error: (res && res.error) || "error" }),
            );
          });
          ctrls.append(allowBtn, denyBtn);
          li.append(top, ctrls);
          els.consoleApprovalsList.append(li);
        }
      }
    }

    if (els.consoleCallsCard && els.consoleCallsList && els.consoleCallsHeading) {
      els.consoleCallsCard.hidden = false;
      els.consoleCallsHeading.textContent = tr("consoleCallsHeading", { count: calls.length });
      els.consoleCallsList.replaceChildren();
      if (calls.length === 0) {
        const empty = document.createElement("li");
        empty.className = "muted";
        empty.textContent = tr("consoleCallsEmpty");
        els.consoleCallsList.append(empty);
      } else {
        for (const call of calls) {
          const li = document.createElement("li");
          li.className = "conv-item";
          const top = document.createElement("div");
          top.className = "conv-item-top";
          const title = document.createElement("span");
          title.className = "conv-item-title mono";
          title.textContent = `${call.tool || "tool"} (${call.call_id.slice(0, 10)})`;
          const killBtn = document.createElement("button");
          killBtn.type = "button";
          killBtn.className = "small-btn danger-link";
          killBtn.textContent = tr("btnKillCall");
          killBtn.addEventListener("click", async () => {
            const res = await sendRuntimeMessage({
              type: "CONSOLE_KILL_CALL",
              callId: call.call_id,
            });
            setFeedback(
              res && res.ok
                ? tr("consoleActionOk")
                : tr("consoleActionFailed", { error: (res && res.error) || "error" }),
            );
          });
          top.append(title, killBtn);
          li.append(top);
          els.consoleCallsList.append(li);
        }
      }
    }

    if (els.consoleAgentsCard && els.consoleAgentsList && els.consoleAgentsHeading) {
      els.consoleAgentsCard.hidden = false;
      const onlineAgents = agents.filter((a) => a && a.status === "online");
      els.consoleAgentsHeading.textContent = tr("consoleAgentsHeading", { count: onlineAgents.length });
      els.consoleAgentsList.replaceChildren();
      if (onlineAgents.length === 0) {
        const empty = document.createElement("li");
        empty.className = "muted";
        empty.textContent = tr("consoleAgentsEmpty");
        els.consoleAgentsList.append(empty);
      } else {
        for (const ag of onlineAgents) {
          const li = document.createElement("li");
          li.className = "conv-item";
          const top = document.createElement("div");
          top.className = "conv-item-top";
          const title = document.createElement("span");
          title.className = "conv-item-title";
          title.textContent = `${ag.name || ag.id} (${ag.os || "unknown"})`;
          const sb = document.createElement("span");
          sb.className = ag.sandbox_tier === "unsandboxed_trusted" ? "badge-review" : "badge-mode";
          sb.textContent = ag.sandbox_tier || "unknown";
          top.append(title, sb);
          li.append(top);
          els.consoleAgentsList.append(li);
        }
      }
    }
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

  function bindEvents() {
    for (const btn of els.tabBtns) {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
      btn.addEventListener("keydown", (event) => {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        event.preventDefault();
        const idx = TAB_IDS.indexOf(state.activeTab);
        const nextIdx =
          event.key === "ArrowRight"
            ? (idx + 1) % TAB_IDS.length
            : (idx - 1 + TAB_IDS.length) % TAB_IDS.length;
        switchTab(TAB_IDS[nextIdx]);
        els.tabBtns[nextIdx].focus();
      });
    }

    if (els.openWorkbenchBtn) {
      els.openWorkbenchBtn.addEventListener("click", async () => {
        const cid = (state.activeTabInfo && state.activeTabInfo.cid) || "";
        const res = await sendRuntimeMessage({ type: "OPEN_WORKBENCH", cid });
        if (res && res.ok) {
          setFeedback(tr("workbenchOpened"));
        } else {
          setFeedback(tr("consoleActionFailed", { error: (res && res.error) || "error" }));
        }
      });
    }

    els.langToggleBtn.addEventListener("click", async () => {
      const nextLang = locale() === "zh-CN" ? "en" : "zh-CN";
      if (await updateSettings((cur) => ({ ...cur, language: nextLang }))) {
        setFeedback(tr("langSaved"));
      }
    });

    els.enabled.addEventListener("change", async () => {
      const checked = els.enabled.checked;
      if (await updateSettings((cur) => ({ ...cur, enabled: checked }))) {
        setFeedback(checked ? tr("enabledToast") : tr("disabledToast"));
      }
    });

    els.manualForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const info = extractConversationInfo(els.manualInput.value);
      if (!info) {
        setFeedback(tr("manualAddInvalid"));
        return;
      }
      const mode = els.manualMode.value;
      const res = await sendRuntimeMessage({
        type: "SET_CONVERSATION_MODE",
        cid: info.cid,
        url: info.url,
        mode,
        watched: true,
      });
      if (res && res.ok) {
        els.manualInput.value = "";
        setFeedback(tr("manualAddOk", { cid: info.cid.slice(0, 8) }));
      } else {
        setFeedback(tr("saveFailed", { error: (res && res.error) || "error" }));
      }
    });

    els.clickMode.addEventListener("change", async () => {
      const clickMode = els.clickMode.value;
      if (await updateSettings((cur) => ({ ...cur, clickMode }))) {
        setFeedback(tr("policyUpdated"));
      }
    });
    els.singleNonA.addEventListener("change", async () => {
      const singleAllowForNonA = els.singleNonA.checked;
      if (await updateSettings((cur) => ({ ...cur, singleAllowForNonA }))) {
        setFeedback(tr("policyUpdated"));
      }
    });
    els.dryRun.addEventListener("change", async () => {
      const checked = els.dryRun.checked;
      if (await updateSettings((cur) => ({ ...cur, dryRun: checked }))) {
        setFeedback(checked ? tr("dryRunEnabled") : tr("dryRunDisabled"));
      }
    });
    els.unknown.addEventListener("change", async () => {
      const allowUnknownTools = els.unknown.checked;
      if (await updateSettings((cur) => ({ ...cur, allowUnknownTools }))) {
        setFeedback(tr("policyUpdated"));
      }
    });
    if (els.appWideAlways) {
      els.appWideAlways.addEventListener("change", async () => {
        const allowAppWideAlways = els.appWideAlways.checked;
        if (await updateSettings((cur) => ({ ...cur, allowAppWideAlways }))) {
          setFeedback(tr("policyUpdated"));
        }
      });
    }
    if (els.extDefaultTier) {
      els.extDefaultTier.addEventListener("change", async () => {
        const extDefaultTier = els.extDefaultTier.value;
        if (await updateSettings((cur) => ({ ...cur, extDefaultTier }))) {
          setFeedback(tr("policyUpdated"));
        }
      });
    }
    if (els.extReadOnlyA) {
      els.extReadOnlyA.addEventListener("change", async () => {
        const extReadOnlyAsTierA = els.extReadOnlyA.checked;
        if (await updateSettings((cur) => ({ ...cur, extReadOnlyAsTierA }))) {
          setFeedback(tr("policyUpdated"));
        }
      });
    }
    if (els.escalateUnsandboxed) {
      els.escalateUnsandboxed.addEventListener("change", async () => {
        const escalateUnsandboxedExec = els.escalateUnsandboxed.checked;
        if (await updateSettings((cur) => ({ ...cur, escalateUnsandboxedExec }))) {
          setFeedback(tr("policyUpdated"));
        }
      });
    }
    for (const btn of els.scopeBtns) {
      btn.addEventListener("click", () => {
        const nextScope = btn.dataset.scope;
        if (!VALID_TOOL_SCOPES.includes(nextScope)) return;
        state.toolScope = nextScope;
        for (const b of els.scopeBtns) {
          b.classList.toggle("active", b.dataset.scope === nextScope);
        }
        renderTiers();
      });
    }
    els.delay.addEventListener("change", async () => {
      const parsed = Number.parseInt(els.delay.value, 10);
      const clickDelayMs = Number.isFinite(parsed) ? parsed : 200;
      if (await updateSettings((cur) => ({ ...cur, clickDelayMs }))) {
        setFeedback(tr("delaySaved", { ms: state.settings.clickDelayMs }));
      }
    });
    els.appNames.addEventListener("change", async () => {
      const appNames = els.appNames.value
        .split(/[,，\n]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (await updateSettings((cur) => ({ ...cur, appNames }))) {
        setFeedback(tr("appNamesSaved", { names: state.settings.appNames.join(", ") }));
      }
    });
    els.toolFilter.addEventListener("input", () => {
      state.toolFilter = els.toolFilter.value;
      renderTiers();
    });

    els.filterScope.addEventListener("change", () => {
      state.historyScope = els.filterScope.value;
      renderHistory();
    });
    els.filterAction.addEventListener("change", () => {
      state.historyAction = els.filterAction.value;
      renderHistory();
    });
    els.filterTier.addEventListener("change", () => {
      state.historyTier = els.filterTier.value;
      renderHistory();
    });

    els.btnRescan.addEventListener("click", async () => {
      try {
        const tab = await queryActiveTab();
        if (!tab) {
          setFeedback(tr("rescanNoTab"));
          return;
        }
        const res = await chrome.tabs.sendMessage(tab.id, { type: "RESCAN_NOW" });
        if (res && res.ok && res.summary) {
          setFeedback(tr("rescanOk", { scanned: res.summary.scanned, matched: res.summary.matched }));
        } else {
          setFeedback(tr("rescanNoTab"));
        }
      } catch (_err) {
        setFeedback(tr("rescanNoTab"));
      }
    });

    els.btnDiag.addEventListener("click", async () => {
      let payload = { lastDiagnostic: state.lastDiagnostic, settings: state.settings };
      try {
        const tab = await queryActiveTab();
        if (tab) {
          const live = await chrome.tabs.sendMessage(tab.id, { type: "GET_DIAGNOSTIC" });
          if (live && live.ok) payload = live;
        }
      } catch (_err) {
        // Fallback to persisted diagnostic snapshot.
      }
      try {
        await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
        setFeedback(tr("diagCopied"));
      } catch (_err) {
        setFeedback(tr("diagFailed"));
      }
    });

    const armOrConfirm = (btn, labelKey, confirmKey, timerRefName) => {
      if (btn.dataset.confirmArmed !== "1") {
        btn.dataset.confirmArmed = "1";
        btn.classList.add("confirm-armed");
        btn.textContent = tr(confirmKey);
        if (timerRefName === "clear") {
          if (clearArmedTimer !== null) clearTimeout(clearArmedTimer);
          clearArmedTimer = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
        } else if (timerRefName === "disconnect") {
          if (disconnectArmedTimer !== null) clearTimeout(disconnectArmedTimer);
          disconnectArmedTimer = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
        } else {
          if (resetArmedTimer !== null) clearTimeout(resetArmedTimer);
          resetArmedTimer = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
        }
        return false;
      }
      disarmConfirm(btn, labelKey, timerRefName);
      return true;
    };

    if (els.consolePairForm) {
      els.consolePairForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const rawUrl = (els.consoleUrlInput && els.consoleUrlInput.value || "").trim();
        let originPattern = "";
        try {
          originPattern = `${new URL(rawUrl).origin}/*`;
        } catch (_err) {
          setFeedback(tr("consolePairFailed", { error: "invalid_url" }));
          return;
        }
        if (chrome.permissions && typeof chrome.permissions.request === "function") {
          try {
            const granted = await chrome.permissions.request({ origins: [originPattern] });
            if (!granted) {
              setFeedback(tr("consolePermissionDenied"));
              return;
            }
          } catch (err) {
            setFeedback(tr("consolePairFailed", { error: String(err) }));
            return;
          }
        }
        const res = await sendRuntimeMessage({ type: "CONSOLE_PAIR_START", baseURL: rawUrl });
        if (res && res.ok && res.pairing) {
          state.pendingPair = {
            baseURL: res.baseURL || rawUrl,
            deviceCode: res.pairing.device_code || "",
            userCode: res.pairing.user_code || "",
            verifyURL: res.pairing.verification_uri_complete || res.pairing.verification_uri || `${res.baseURL}/console/app`,
          };
          renderConsole();
          setFeedback(tr("consolePairStarted", { code: state.pendingPair.userCode }));
        } else {
          setFeedback(tr("consolePairFailed", { error: (res && res.error) || "error" }));
        }
      });
    }

    if (els.btnConsoleOpenVerify) {
      els.btnConsoleOpenVerify.addEventListener("click", async () => {
        if (!state.pendingPair || !state.pendingPair.verifyURL) return;
        if (chrome.tabs && typeof chrome.tabs.create === "function") {
          await chrome.tabs.create({ url: state.pendingPair.verifyURL, active: true });
        }
      });
    }

    if (els.btnConsolePoll) {
      els.btnConsolePoll.addEventListener("click", async () => {
        if (!state.pendingPair) return;
        const res = await sendRuntimeMessage({
          type: "CONSOLE_PAIR_POLL",
          baseURL: state.pendingPair.baseURL,
          deviceCode: state.pendingPair.deviceCode,
        });
        if (res && res.ok && res.status === "paired") {
          state.pendingPair = null;
          setFeedback(tr("consolePairSuccess"));
        } else if (res && res.ok && res.status === "pending") {
          setFeedback(tr("consolePairPending"));
        } else {
          setFeedback(tr("consolePairFailed", { error: (res && res.error) || "error" }));
        }
      });
    }

    if (els.btnConsoleCancelPair) {
      els.btnConsoleCancelPair.addEventListener("click", () => {
        state.pendingPair = null;
        renderConsole();
      });
    }

    if (els.btnConsoleRefresh) {
      els.btnConsoleRefresh.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({ type: "CONSOLE_REFRESH_SNAPSHOT" });
        if (res && res.ok) setFeedback(tr("consoleRefreshedOk"));
        else setFeedback(tr("consoleActionFailed", { error: (res && res.error) || "error" }));
      });
    }

    if (els.btnConsoleRotate) {
      els.btnConsoleRotate.addEventListener("click", async () => {
        const res = await sendRuntimeMessage({ type: "CONSOLE_ROTATE_TOKEN" });
        if (res && res.ok) setFeedback(tr("consoleRotatedOk"));
        else setFeedback(tr("consoleActionFailed", { error: (res && res.error) || "error" }));
      });
    }

    if (els.btnConsoleDisconnect) {
      els.btnConsoleDisconnect.addEventListener("click", async () => {
        if (!armOrConfirm(els.btnConsoleDisconnect, "btnConsoleDisconnect", "btnConsoleDisconnectConfirm", "disconnect")) {
          return;
        }
        const res = await sendRuntimeMessage({ type: "CONSOLE_DISCONNECT" });
        if (res && res.ok) {
          state.consoleAuth = null;
          state.consoleSnapshot = null;
          state.syncedPluginTools = {};
          state.consoleStreamLive = false;
          renderConsole();
          setFeedback(tr("consoleDisconnectedOk"));
        } else {
          setFeedback(tr("consoleActionFailed", { error: (res && res.error) || "error" }));
        }
      });
    }

    if (els.btnExportPolicy) {
      els.btnExportPolicy.addEventListener("click", async () => {
        const payload = JSON.stringify(exportPolicyBundle(state.settings), null, 2);
        try {
          await navigator.clipboard.writeText(payload);
          setFeedback(tr("policyExportedOk"));
        } catch (_err) {
          setFeedback(tr("diagFailed"));
        }
      });
    }

    if (els.btnImportPolicy) {
      els.btnImportPolicy.addEventListener("click", async () => {
        const raw = (els.importPolicyInput && els.importPolicyInput.value) || "";
        let imported;
        try {
          imported = importPolicyBundle(raw);
        } catch (err) {
          setFeedback(tr("policyImportFailed", { error: String(err.message || err) }));
          return;
        }
        if (await updateSettings(() => imported)) {
          if (els.importPolicyInput) els.importPolicyInput.value = "";
          setFeedback(tr("policyImportedOk"));
        }
      });
    }

    els.btnClear.addEventListener("click", async () => {
      if (!armOrConfirm(els.btnClear, "btnClear", "btnClearConfirm", "clear")) return;
      try {
        const res = await chrome.runtime.sendMessage({ type: "CLEAR_HISTORY" });
        if (!res || !res.ok) {
          throw new Error((res && res.error) || "clear rejected");
        }
        state.stats = normalizeStats(res.stats);
        state.logs = [];
        state.lastDiagnostic = null;
        renderHistory();
        setFeedback(tr("clearedOk"));
      } catch (err) {
        setFeedback(tr("clearFailed", { error: String(err) }));
      }
    });

    els.language.addEventListener("change", async () => {
      const language = els.language.value;
      if (await updateSettings((cur) => ({ ...cur, language }))) {
        setFeedback(tr("langSaved"));
      }
    });
    els.keepalive.addEventListener("change", async () => {
      const backgroundKeepalive = els.keepalive.checked;
      if (await updateSettings((cur) => ({ ...cur, backgroundKeepalive }))) {
        setFeedback(tr("settingsSaved"));
      }
    });
    els.autoGroup.addEventListener("change", async () => {
      const autoTabGroup = els.autoGroup.checked;
      if (await updateSettings((cur) => ({ ...cur, autoTabGroup }))) {
        setFeedback(tr("settingsSaved"));
      }
    });
    els.groupTitle.addEventListener("change", async () => {
      const tabGroupTitle = els.groupTitle.value;
      const ok = await updateSettings((cur) => ({ ...cur, tabGroupTitle }));
      if (ok) {
        els.groupTitle.value = state.settings.tabGroupTitle;
        setFeedback(tr("settingsSaved"));
      }
    });
    els.preventDiscard.addEventListener("change", async () => {
      const preventTabDiscard = els.preventDiscard.checked;
      if (await updateSettings((cur) => ({ ...cur, preventTabDiscard }))) {
        setFeedback(tr("settingsSaved"));
      }
    });

    els.btnReset.addEventListener("click", async () => {
      if (!armOrConfirm(els.btnReset, "btnReset", "btnResetConfirm", "reset")) return;
      if (await updateSettings(() => cloneDefaults())) {
        setFeedback(tr("resetOk"));
      }
    });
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
