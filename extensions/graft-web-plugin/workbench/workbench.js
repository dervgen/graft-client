(function initGraftAntigravityWorkbench() {
  "use strict";

  // Antigravity Three-Pane Workbench controller (v0.3.0).
  // 100% network-free with respect to HTTP/XHR/WebSocket/EventSource:
  // - Gemini conversation mirror & prompt relay use chrome.runtime.sendMessage + Port.
  // - Blind WebRTC signaling uses a Port-scoped bridge to background/rtc-signaling-bridge.js.
  // - Direct P2P task/resource records stream over RTCPeerConnection DataChannel (graft-tasks-v1).
  const i18nMod = globalThis.WebAntigravityI18n;
  const toolsMod = globalThis.WebAntigravityTools;
  const modesMod = globalThis.WebAntigravityModes;
  const mdMod = globalThis.GraftSafeMarkdown;
  const rtcMod = globalThis.GraftRTCTaskClient;
  const wbPortMod = globalThis.GraftWorkbenchPort;
  const wbRenderMod = globalThis.GraftWorkbenchRender;

  const { resolveLocale, t } = i18nMod;
  const { STORAGE_KEYS, VALID_MODES, cloneDefaults, normalizeSettings } = toolsMod;
  const { normalizeConversations } = modesMod;
  const { renderMarkdownToFragment, extractArtifactsFromTurns } = mdMod;
  const { CODE_REMOTE_VIEW_DISABLED, createRTCTaskClient } = rtcMod;
  const { createPortBridge } = wbPortMod;

  const SUBTABS = ["sessions", "operations", "commands", "files", "prs", "logs"];
  const TOAST_AUTO_DISMISS_MS = 8000;

  const state = {
    settings: cloneDefaults(),
    conversations: {},
    consoleAuth: null,
    consoleSnapshot: null,
    geminiTabs: [],
    selectedTabId: -1,
    selectedCid: "",
    chatSnapshot: null,
    artifacts: [],
    readerArtifact: null,
    readerView: "rendered", // "rendered" | "source" | "split"
    selectedAgentId: "",
    rtcStatus: "disconnected", // "disconnected" | "connecting" | "connected" | "latched" | "error"
    rtcData: {
      hello: null,
      resources: null,
      sessions: [],
      operations: [],
      commands: [],
      files: [],
      pullRequests: [],
      logs: [],
    },
    activeSubtab: "sessions",
  };

  const els = wbRenderMod.queryWorkbenchElements(document);

  let rtcClient = null;

  function locale() {
    return resolveLocale(state.settings.language);
  }

  function tr(key, params) {
    return t(locale(), key, params);
  }

  function setFeedback(msg) {
    if (els.feedback) {
      els.feedback.textContent = msg || "";
    }
  }

  async function sendRuntimeMessage(payload) {
    try {
      return await chrome.runtime.sendMessage(payload);
    } catch (err) {
      return { ok: false, error: String(err) };
    }
  }

  function notifyToast({ tone = "warn", title, body }) {
    wbRenderMod.showFloatingToast(document, els.toastRegion, {
      tone,
      title,
      body,
      tr,
      autoDismissMs: TOAST_AUTO_DISMISS_MS,
    });
  }

  function agentLabelById(agentId) {
    const list = (state.consoleSnapshot && Array.isArray(state.consoleSnapshot.agents) && state.consoleSnapshot.agents) || [];
    const found = list.find((a) => a && a.id === agentId);
    return (found && (found.name || found.id)) || agentId;
  }

  function initRTCClient() {
    const bridge = createPortBridge();
    rtcClient = createRTCTaskClient({
      bridge,
      onStateChange: (st) => {
        state.rtcStatus = st.state || "disconnected";
        if (st.agentId) state.selectedAgentId = st.agentId;
        renderAgentsList();
        renderInspector();
      },
      onDataUpdate: (cache) => {
        state.rtcData = cache;
        recomputeArtifacts();
        renderArtifacts();
        renderInspector();
      },
      onNotice: (notice) => {
        const label = agentLabelById(notice.agentId);
        if (notice.kind === CODE_REMOTE_VIEW_DISABLED) {
          notifyToast({
            tone: "warn",
            title: tr("wbToastRemoteDisabledTitle"),
            body: tr("wbToastRemoteDisabledBody", { agent: label }),
          });
        } else if (notice.kind === "rejected_by_user") {
          notifyToast({
            tone: "warn",
            title: tr("wbToastRejectedTitle"),
            body: tr("wbToastRejectedBody", { agent: label, reason: notice.reason || "rejected_by_user" }),
          });
        } else {
          notifyToast({
            tone: "danger",
            title: tr("wbToastRtcErrorTitle"),
            body: `${label}: ${notice.reason || notice.code || "error"}`,
          });
        }
      },
    });
  }

  function recomputeArtifacts() {
    state.artifacts = wbRenderMod.mergeArtifacts(state.chatSnapshot, state.rtcData.files, extractArtifactsFromTurns);
  }

  function openReader(artifact) {
    if (!artifact) return;
    state.readerArtifact = artifact;
    renderReader();
  }

  function applyStaticI18n() {
    wbRenderMod.applyStaticI18n(document, els, locale(), tr);
  }

  function selectedTab() {
    return state.geminiTabs.find((tItem) => tItem.tabId === state.selectedTabId) || null;
  }

  function effectiveModeForSelected() {
    const tab = selectedTab();
    if (tab && tab.isDraft && tab.draftMode && VALID_MODES.includes(tab.draftMode)) {
      return tab.draftMode;
    }
    const cid = (tab && tab.cid) || state.selectedCid;
    const entry = cid && state.conversations[cid];
    if (entry && VALID_MODES.includes(entry.mode)) {
      return entry.mode;
    }
    return state.settings.defaultMode || "auto";
  }

  function renderModeBar() {
    const tab = selectedTab();
    const hasTarget = Boolean((tab && tab.isDraft) || (tab && tab.cid) || state.selectedCid);
    wbRenderMod.renderModeBar(document, els.modeBar, {
      validModes: VALID_MODES,
      activeMode: effectiveModeForSelected(),
      hasTarget,
      tr,
      onSelectMode: async (m) => {
        const curTab = selectedTab();
        if (curTab && curTab.isDraft) {
          const res = await sendRuntimeMessage({ type: "SET_DRAFT_MODE", tabId: curTab.tabId, mode: m });
          if (res && res.ok === false) {
            setFeedback(res.error || "mode_update_failed");
          }
          await refreshGeminiTabs();
          return;
        }
        const cid = (curTab && curTab.cid) || state.selectedCid;
        if (!cid) return;
        const res = await sendRuntimeMessage({
          type: "SET_CONVERSATION_MODE",
          cid,
          url: (curTab && curTab.url) || `https://gemini.google.com/app/${cid}`,
          mode: m,
          watched: m === "turbo",
        });
        if (res && res.ok === false) {
          setFeedback(res.error || "mode_update_failed");
        }
      },
    });
  }

  function renderConversationsList() {
    wbRenderMod.renderConversationsList(document, {
      convList: els.convList,
      convsCount: els.convsCount,
      geminiTabs: state.geminiTabs,
      selectedTabId: state.selectedTabId,
      tr,
      onSelectTab: (tab) => {
        state.selectedTabId = tab.tabId;
        state.selectedCid = tab.cid || "";
        renderConversationsList();
        renderModeBar();
        void pullSelectedTabSnapshot();
      },
    });
  }

  function renderAgentsList() {
    wbRenderMod.renderAgentsList(document, {
      agentList: els.agentList,
      agentsCount: els.agentsCount,
      consoleAuth: state.consoleAuth,
      consoleSnapshot: state.consoleSnapshot,
      selectedAgentId: state.selectedAgentId,
      rtcStatus: state.rtcStatus,
      rtcClient,
      tr,
      onConnectAgent: (agentId) => {
        state.selectedAgentId = agentId;
        if (rtcClient) {
          void rtcClient.connect(agentId, { manual: true });
        }
      },
    });
  }

  function renderChatStream() {
    wbRenderMod.renderChatStream(document, {
      chatStream: els.chatStream,
      degradedBanner: els.degradedBanner,
      chatSnapshot: state.chatSnapshot,
      tr,
      renderMarkdownToFragment,
      onOpenArtifact: (art) => openReader(art),
    });
  }

  function renderReader() {
    wbRenderMod.renderReader(document, els, {
      readerArtifact: state.readerArtifact,
      readerView: state.readerView,
      renderMarkdownToFragment,
    });
  }

  function renderArtifacts() {
    wbRenderMod.renderArtifacts(document, {
      artifactsList: els.artifactsList,
      artifactsCount: els.artifactsCount,
      artifacts: state.artifacts,
      tr,
      onOpenArtifact: (art) => openReader(art),
    });
  }

  const consoleActionHandlers = {
    onDecideApproval: async (approvalId, decision) => {
      const res = await sendRuntimeMessage({ type: "CONSOLE_DECIDE_APPROVAL", approvalId, decision });
      if (!res || res.ok === false) {
        const msg = (res && res.error) || "approval_failed";
        setFeedback(msg);
        notifyToast({ tone: "danger", title: tr("wbPriorityHeading"), body: `${decision} (${approvalId}): ${msg}` });
        return { ok: false, error: msg };
      }
      return res;
    },
    onKillCall: async (callId) => {
      const res = await sendRuntimeMessage({ type: "CONSOLE_KILL_CALL", callId });
      if (!res || res.ok === false) {
        const msg = (res && res.error) || "kill_failed";
        setFeedback(msg);
        notifyToast({ tone: "danger", title: tr("wbPriorityHeading"), body: `kill (${callId}): ${msg}` });
        return { ok: false, error: msg };
      }
      return res;
    },
    onActionError: (msg) => {
      setFeedback(msg || "action_failed");
    },
  };

  function renderInspector() {
    wbRenderMod.renderInspector(document, els, {
      rtcStatus: state.rtcStatus,
      selectedAgentId: state.selectedAgentId,
      rtcData: state.rtcData,
      activeSubtab: state.activeSubtab,
      consoleSnapshot: state.consoleSnapshot,
      agentLabelById,
      tr,
      consoleActionHandlers,
      wbPortMod,
    });
  }

  function renderAll() {
    applyStaticI18n();
    renderModeBar();
    renderConversationsList();
    renderAgentsList();
    renderChatStream();
    renderReader();
    renderArtifacts();
    renderInspector();
  }

  async function pullSelectedTabSnapshot() {
    if (state.selectedTabId < 0) {
      state.chatSnapshot = null;
      recomputeArtifacts();
      renderChatStream();
      renderArtifacts();
      return;
    }
    const res = await sendRuntimeMessage({
      type: "WORKBENCH_PULL_TAB",
      tabId: state.selectedTabId,
      watch: true,
    });
    if (res && res.ok && res.snapshot) {
      state.chatSnapshot = res.snapshot;
      if (res.meta && res.meta.cid) {
        state.selectedCid = res.meta.cid;
      }
    } else {
      state.chatSnapshot = { degraded: false, turns: [] };
    }
    recomputeArtifacts();
    renderChatStream();
    renderArtifacts();
  }

  async function refreshGeminiTabs(preferredCid = "") {
    const res = await sendRuntimeMessage({ type: "LIST_GEMINI_TABS" });
    state.geminiTabs = (res && res.ok && Array.isArray(res.tabs) && res.tabs) || [];
    if (preferredCid) {
      const byCid = state.geminiTabs.find((tItem) => tItem.cid === preferredCid);
      if (byCid) {
        state.selectedTabId = byCid.tabId;
        state.selectedCid = byCid.cid;
      }
    }
    if (state.selectedTabId < 0 || !state.geminiTabs.some((tItem) => tItem.tabId === state.selectedTabId)) {
      const activeGemini = state.geminiTabs.find((tItem) => tItem.active) || state.geminiTabs[0] || null;
      state.selectedTabId = activeGemini ? activeGemini.tabId : -1;
      state.selectedCid = activeGemini ? activeGemini.cid : "";
    }
    renderConversationsList();
    renderModeBar();
    await pullSelectedTabSnapshot();
  }

  async function submitPrompt(autoSend) {
    const text = (els.promptInput && els.promptInput.value.trim()) || "";
    if (!text || state.selectedTabId < 0) return;
    const res = await sendRuntimeMessage({
      type: "WORKBENCH_SEND_PROMPT",
      tabId: state.selectedTabId,
      text,
      autoSend,
    });
    if (res && res.ok) {
      if (autoSend && res.sent) {
        els.promptInput.value = "";
        setFeedback(tr("wbPromptSent"));
      } else {
        setFeedback(tr("wbPromptDrafted"));
      }
    } else {
      setFeedback(tr("wbPromptFailed"));
    }
  }

  function bindEvents() {
    els.btnSync.addEventListener("click", () => {
      void refreshGeminiTabs();
    });

    els.btnFocusTab.addEventListener("click", async () => {
      const tab = selectedTab();
      if (!tab) return;
      if (tab.cid) {
        await sendRuntimeMessage({ type: "FOCUS_OR_OPEN_CONVERSATION", cid: tab.cid, url: tab.url });
      } else if (chrome.tabs && typeof chrome.tabs.update === "function") {
        await chrome.tabs.update(tab.tabId, { active: true });
      }
    });

    els.btnLang.addEventListener("click", async () => {
      const nextLang = locale() === "zh-CN" ? "en" : "zh-CN";
      state.settings = normalizeSettings({ ...state.settings, language: nextLang });
      await chrome.storage.local.set({ [STORAGE_KEYS.settings]: state.settings });
      applyStaticI18n();
      renderModeBar();
      renderConversationsList();
      renderAgentsList();
      renderReader();
      renderArtifacts();
      renderInspector();
    });

    for (const [btn, viewMode] of [
      [els.readerModeRendered, "rendered"],
      [els.readerModeSource, "source"],
      [els.readerModeSplit, "split"],
    ]) {
      btn.addEventListener("click", () => {
        state.readerView = viewMode;
        renderReader();
      });
    }

    els.readerClose.addEventListener("click", () => {
      state.readerArtifact = null;
      renderReader();
    });

    els.promptForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      void submitPrompt(true);
    });

    els.btnDraft.addEventListener("click", () => {
      void submitPrompt(false);
    });

    els.btnRtcRetry.addEventListener("click", () => {
      if (state.selectedAgentId && rtcClient) {
        void rtcClient.connect(state.selectedAgentId, { manual: true });
      }
    });

    els.btnRtcDisconnect.addEventListener("click", () => {
      if (rtcClient) {
        void rtcClient.disconnect("user_disconnected");
      }
    });

    wbRenderMod.bindSubtabControls(els.subtabBtns, SUBTABS, (sub) => {
      state.activeSubtab = sub;
      renderInspector();
    });
  }

  function handleStorageChanged(changes, areaName) {
    if (areaName !== "local" || !changes || typeof changes !== "object") return;
    let touchedSettings = false;
    let langChanged = false;
    let touchedConvs = false;
    let touchedConsole = false;

    if (changes[STORAGE_KEYS.settings]) {
      const prevLang = locale();
      state.settings = normalizeSettings(changes[STORAGE_KEYS.settings].newValue);
      touchedSettings = true;
      langChanged = prevLang !== locale();
    }
    if (changes[STORAGE_KEYS.conversations]) {
      state.conversations = normalizeConversations(changes[STORAGE_KEYS.conversations].newValue);
      touchedConvs = true;
    }
    if (changes[STORAGE_KEYS.consoleAuth]) {
      state.consoleAuth = changes[STORAGE_KEYS.consoleAuth].newValue || null;
      if (!state.consoleAuth && rtcClient) {
        void rtcClient.disconnect("console_disconnected");
      }
      touchedConsole = true;
    }
    if (changes[STORAGE_KEYS.consoleSnapshot]) {
      state.consoleSnapshot = changes[STORAGE_KEYS.consoleSnapshot].newValue || null;
      touchedConsole = true;
    }

    // Targeted partial rendering by changed key: never rebuild chatStream on storage updates
    // so active user text selections and scroll position stay intact.
    if (langChanged) {
      applyStaticI18n();
      renderModeBar();
      renderConversationsList();
      renderAgentsList();
      renderReader();
      renderArtifacts();
      renderInspector();
      return;
    }
    if (touchedSettings || touchedConvs) {
      renderModeBar();
    }
    if (touchedConvs) {
      renderConversationsList();
    }
    if (touchedConsole) {
      renderAgentsList();
      renderInspector();
    }
  }

  async function init() {
    let preferredCid = "";
    try {
      const params = new URLSearchParams(location.search || "");
      preferredCid = params.get("cid") || "";
    } catch (_err) {
      preferredCid = "";
    }

    try {
      const stored = await chrome.storage.local.get([
        STORAGE_KEYS.settings,
        STORAGE_KEYS.conversations,
        STORAGE_KEYS.consoleAuth,
        STORAGE_KEYS.consoleSnapshot,
      ]);
      state.settings = normalizeSettings(stored[STORAGE_KEYS.settings]);
      state.conversations = normalizeConversations(stored[STORAGE_KEYS.conversations]);
      state.consoleAuth = stored[STORAGE_KEYS.consoleAuth] || null;
      state.consoleSnapshot = stored[STORAGE_KEYS.consoleSnapshot] || null;
    } catch (_err) {
      // Use defaults if storage read fails in test harness.
    }

    initRTCClient();

    if (chrome.runtime && typeof chrome.runtime.connect === "function") {
      try {
        chrome.runtime.connect({ name: "graft-sidepanel-console" });
        const mirrorPort = chrome.runtime.connect({ name: "graft-workbench-mirror" });
        if (mirrorPort && mirrorPort.onMessage && typeof mirrorPort.onMessage.addListener === "function") {
          mirrorPort.onMessage.addListener((msg) => {
            if (msg && msg.type === "WORKBENCH_MIRROR_FRAME" && msg.tabId === state.selectedTabId && msg.snapshot) {
              state.chatSnapshot = msg.snapshot;
              recomputeArtifacts();
              renderChatStream();
              renderArtifacts();
            }
          });
        }
      } catch (_err) {
        // Ports optional in minimal unit test environments.
      }
    }

    if (chrome.storage && chrome.storage.onChanged) {
      chrome.storage.onChanged.addListener(handleStorageChanged);
    }

    bindEvents();
    renderAll();
    await refreshGeminiTabs(preferredCid);
  }

  void init();
})();
