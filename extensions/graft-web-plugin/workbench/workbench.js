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

  const { resolveLocale, t } = i18nMod;
  const { STORAGE_KEYS, cloneDefaults, normalizeSettings } = toolsMod;
  const { CONV_MODES, normalizeConversations } = modesMod;
  const { renderMarkdownToFragment, extractArtifactsFromTurns } = mdMod;
  const { CODE_REMOTE_VIEW_DISABLED, createRTCTaskClient } = rtcMod;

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

  const els = {
    modeBar: document.getElementById("wb-mode-bar"),
    btnSync: document.getElementById("wb-btn-sync"),
    btnFocusTab: document.getElementById("wb-btn-focus-tab"),
    btnLang: document.getElementById("wb-btn-lang"),
    toastRegion: document.getElementById("wb-toast-region"),
    convsCount: document.getElementById("wb-convs-count"),
    convList: document.getElementById("wb-conv-list"),
    agentsCount: document.getElementById("wb-agents-count"),
    agentList: document.getElementById("wb-agent-list"),
    degradedBanner: document.getElementById("wb-dom-degraded-banner"),
    chatStream: document.getElementById("wb-chat-stream"),
    readerDrawer: document.getElementById("wb-reader-drawer"),
    readerTitle: document.getElementById("wb-reader-title"),
    readerLang: document.getElementById("wb-reader-lang"),
    readerModeRendered: document.getElementById("wb-reader-mode-rendered"),
    readerModeSource: document.getElementById("wb-reader-mode-source"),
    readerModeSplit: document.getElementById("wb-reader-mode-split"),
    readerClose: document.getElementById("wb-reader-close"),
    readerRendered: document.getElementById("wb-reader-rendered"),
    readerSource: document.getElementById("wb-reader-source"),
    promptForm: document.getElementById("wb-prompt-form"),
    promptInput: document.getElementById("wb-prompt-input"),
    btnDraft: document.getElementById("wb-btn-draft"),
    btnSend: document.getElementById("wb-btn-send"),
    feedback: document.getElementById("wb-feedback"),
    artifactsCount: document.getElementById("wb-artifacts-count"),
    artifactsList: document.getElementById("wb-artifacts-list"),
    rtcBadge: document.getElementById("wb-rtc-badge"),
    rtcAgentLabel: document.getElementById("wb-rtc-agent-label"),
    btnRtcRetry: document.getElementById("wb-btn-rtc-retry"),
    btnRtcDisconnect: document.getElementById("wb-btn-rtc-disconnect"),
    rtcResources: document.getElementById("wb-rtc-resources"),
    subtabBtns: Array.from(document.querySelectorAll(".wb-subtab")),
    rtcRecords: document.getElementById("wb-rtc-records"),
  };

  let rtcClient = null;
  let rtcPort = null;
  let rtcReqSeq = 0;
  const pendingPortOpens = new Map();
  const pendingPortConfigs = new Map();
  const signalCallbacks = new Map();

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

  function showFloatingToast({ tone = "warn", title, body }) {
    if (!els.toastRegion) return;
    const toast = document.createElement("div");
    toast.className = tone === "danger" ? "wb-toast wb-toast-danger" : "wb-toast wb-toast-warn";

    const copy = document.createElement("div");
    copy.className = "wb-toast-copy";
    const titleEl = document.createElement("div");
    titleEl.className = "wb-toast-title";
    titleEl.textContent = title || "";
    const bodyEl = document.createElement("div");
    bodyEl.className = "wb-toast-body";
    bodyEl.textContent = body || "";
    copy.append(titleEl, bodyEl);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "wb-btn-xs";
    closeBtn.setAttribute("aria-label", tr("wbToastDismissLabel"));
    closeBtn.textContent = "×";

    let timer = null;
    const removeToast = () => {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      if (toast.parentElement) {
        toast.parentElement.removeChild(toast);
      }
    };
    closeBtn.addEventListener("click", removeToast);
    timer = setTimeout(removeToast, TOAST_AUTO_DISMISS_MS);

    toast.append(copy, closeBtn);
    els.toastRegion.append(toast);
    while (els.toastRegion.children.length > 4) {
      els.toastRegion.removeChild(els.toastRegion.children[0]);
    }
  }

  function ensureRTCPortBridge() {
    if (!chrome.runtime || typeof chrome.runtime.connect !== "function") {
      return {
        getConfig: async () => ({ ice_servers: [] }),
        openSession: async () => {
          throw new Error("runtime_port_unavailable");
        },
        sendSignal: async () => {},
        closeSession: async () => {},
      };
    }
    if (!rtcPort) {
      rtcPort = chrome.runtime.connect({ name: "graft-workbench-rtc" });
      if (rtcPort && rtcPort.onMessage && typeof rtcPort.onMessage.addListener === "function") {
        rtcPort.onMessage.addListener((msg) => {
          if (!msg || typeof msg !== "object") return;
          if (msg.type === "RTC_CONFIG_RESULT" && pendingPortConfigs.has(msg.reqId)) {
            const waiter = pendingPortConfigs.get(msg.reqId);
            pendingPortConfigs.delete(msg.reqId);
            if (msg.ok) waiter.resolve(msg.config || {});
            else waiter.resolve({ ice_servers: [] });
          } else if (msg.type === "RTC_SESSION_CREATED" && pendingPortOpens.has(msg.reqId)) {
            const waiter = pendingPortOpens.get(msg.reqId);
            pendingPortOpens.delete(msg.reqId);
            if (waiter.onSignal) {
              signalCallbacks.set(msg.sessionId, waiter.onSignal);
            }
            waiter.resolve({
              sessionId: msg.sessionId,
              iceServers: msg.iceServers || [],
              channelLabel: msg.channelLabel || "graft-tasks-v1",
            });
          } else if (msg.type === "RTC_OPEN_ERROR" && pendingPortOpens.has(msg.reqId)) {
            const waiter = pendingPortOpens.get(msg.reqId);
            pendingPortOpens.delete(msg.reqId);
            const err = new Error(msg.message || "rtc_open_failed");
            err.status = msg.status || 0;
            err.code = msg.code || "";
            waiter.reject(err);
          } else if (msg.type === "RTC_SIGNAL_EVENT" && msg.sessionId) {
            const cb = signalCallbacks.get(msg.sessionId);
            if (cb) cb(msg.signal);
          }
        });
      }
    }
    return {
      getConfig: () =>
        new Promise((resolve) => {
          const reqId = `cfg_${++rtcReqSeq}`;
          pendingPortConfigs.set(reqId, { resolve });
          rtcPort.postMessage({ type: "RTC_GET_CONFIG", reqId });
        }),
      openSession: (agentId, sdp, onSignal) =>
        new Promise((resolve, reject) => {
          const reqId = `open_${++rtcReqSeq}`;
          pendingPortOpens.set(reqId, { resolve, reject, onSignal });
          rtcPort.postMessage({ type: "RTC_OPEN_SESSION", reqId, agentId, sdp });
        }),
      sendSignal: async (sessionId, signal) => {
        if (rtcPort) {
          rtcPort.postMessage({ type: "RTC_SEND_SIGNAL", sessionId, signal });
        }
      },
      closeSession: async (sessionId, stopEventsOnly) => {
        if (!stopEventsOnly) {
          signalCallbacks.delete(sessionId);
        }
        if (rtcPort) {
          rtcPort.postMessage({
            type: "RTC_CLOSE_SESSION",
            sessionId,
            stopEventsOnly: Boolean(stopEventsOnly),
          });
        }
      },
    };
  }

  function agentLabelById(agentId) {
    const list = (state.consoleSnapshot && Array.isArray(state.consoleSnapshot.agents) && state.consoleSnapshot.agents) || [];
    const found = list.find((a) => a && a.id === agentId);
    return (found && (found.name || found.id)) || agentId;
  }

  function initRTCClient() {
    const bridge = ensureRTCPortBridge();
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
          showFloatingToast({
            tone: "warn",
            title: tr("wbToastRemoteDisabledTitle"),
            body: tr("wbToastRemoteDisabledBody", { agent: label }),
          });
        } else if (notice.kind === "rejected_by_user") {
          showFloatingToast({
            tone: "warn",
            title: tr("wbToastRejectedTitle"),
            body: tr("wbToastRejectedBody", { agent: label, reason: notice.reason || "rejected_by_user" }),
          });
        } else {
          showFloatingToast({
            tone: "danger",
            title: tr("wbToastRtcErrorTitle"),
            body: `${label}: ${notice.reason || notice.code || "error"}`,
          });
        }
      },
    });
  }

  function recomputeArtifacts() {
    const turns = (state.chatSnapshot && Array.isArray(state.chatSnapshot.turns) && state.chatSnapshot.turns) || [];
    const fromTurns = extractArtifactsFromTurns(turns);
    const seenPaths = new Set(fromTurns.filter((a) => a.path).map((a) => a.path));
    const fromRTCFiles = [];
    for (const f of state.rtcData.files || []) {
      if (!f || typeof f.path !== "string" || seenPaths.has(f.path)) continue;
      seenPaths.add(f.path);
      const isMd = f.path.toLowerCase().endsWith(".md");
      fromRTCFiles.push({
        id: `rtc_file_${f.id || f.path}`,
        kind: isMd ? "markdown_path" : "file_path",
        title: f.path,
        path: f.path,
        language: isMd ? "markdown" : f.path.split(".").pop() || "text",
        content: `# ${f.path}\n\n- Access: \`${f.access_kind || "read"}\`\n- Workspace: \`${f.workspace_id || "-"}\`\n- Repo: \`${f.repo || "-"}\`\n- Recorded: \`${f.created_at || "-"}\``,
        isMarkdown: true,
      });
    }
    state.artifacts = [...fromTurns, ...fromRTCFiles].slice(0, 80);
  }

  function openReader(artifact) {
    if (!artifact) return;
    state.readerArtifact = artifact;
    renderReader();
  }

  function applyStaticI18n() {
    const loc = locale();
    document.documentElement.lang = loc;
    for (const el of document.querySelectorAll("[data-i18n]")) {
      const key = el.getAttribute("data-i18n");
      if (key) el.textContent = tr(key);
    }
    if (els.btnLang) {
      els.btnLang.textContent = tr("langToggleShort");
      els.btnLang.title = tr("langToggleTitle");
    }
    if (els.promptInput) {
      els.promptInput.placeholder = tr("wbPromptPlaceholder");
    }
  }

  function selectedTab() {
    return state.geminiTabs.find((tItem) => tItem.tabId === state.selectedTabId) || null;
  }

  function effectiveModeForSelected() {
    const tab = selectedTab();
    if (tab && tab.isDraft && tab.draftMode && tab.draftMode !== "inherit") {
      return tab.draftMode;
    }
    const cid = (tab && tab.cid) || state.selectedCid;
    const entry = cid && state.conversations[cid];
    if (entry && CONV_MODES.includes(entry.mode)) {
      return entry.mode;
    }
    return state.settings.defaultMode || "auto";
  }

  function renderModeBar() {
    if (!els.modeBar) return;
    const activeMode = effectiveModeForSelected();
    const nodes = [];
    const modeKeys = {
      review: "modeReview",
      ask: "modeAsk",
      auto: "modeAuto",
      turbo: "modeTurbo",
    };
    for (const m of CONV_MODES) {
      const btn = document.createElement("button");
      btn.type = "button";
      let cls = "wb-mode-chip";
      if (m === activeMode) {
        if (m === "turbo") cls += " active-turbo";
        else if (m === "review") cls += " active-review";
        else cls += " active";
      }
      btn.className = cls;
      btn.textContent = tr(modeKeys[m]);
      btn.addEventListener("click", async () => {
        const tab = selectedTab();
        if (tab && tab.isDraft) {
          await sendRuntimeMessage({ type: "SET_DRAFT_MODE", tabId: tab.tabId, mode: m });
          await refreshGeminiTabs();
          return;
        }
        const cid = (tab && tab.cid) || state.selectedCid;
        if (!cid) return;
        await sendRuntimeMessage({
          type: "SET_CONVERSATION_MODE",
          cid,
          url: (tab && tab.url) || `https://gemini.google.com/app/${cid}`,
          mode: m,
          watched: m === "turbo",
        });
      });
      nodes.push(btn);
    }
    els.modeBar.replaceChildren(...nodes);
  }

  function renderConversationsList() {
    if (!els.convList || !els.convsCount) return;
    els.convsCount.textContent = String(state.geminiTabs.length);
    if (state.geminiTabs.length === 0) {
      const li = document.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbConvsEmpty");
      els.convList.replaceChildren(li);
      return;
    }
    const items = [];
    for (const tab of state.geminiTabs) {
      const li = document.createElement("li");
      li.className =
        tab.tabId === state.selectedTabId
          ? "wb-item wb-item-clickable wb-item-active"
          : "wb-item wb-item-clickable";
      const row = document.createElement("div");
      row.className = "wb-item-row";
      const title = document.createElement("span");
      title.className = "wb-item-title";
      title.textContent = tab.title || (tab.isDraft ? tr("draftConvTitle") : tr("convUntitled"));
      const badge = document.createElement("span");
      badge.className = "wb-badge";
      badge.textContent = tab.cid ? tab.cid.slice(0, 8) : "draft";
      row.append(title, badge);

      const sub = document.createElement("div");
      sub.className = "wb-item-sub wb-mono";
      sub.textContent = tab.url;
      li.append(row, sub);
      li.addEventListener("click", () => {
        state.selectedTabId = tab.tabId;
        state.selectedCid = tab.cid || "";
        renderConversationsList();
        renderModeBar();
        void pullSelectedTabSnapshot();
      });
      items.push(li);
    }
    els.convList.replaceChildren(...items);
  }

  function renderAgentsList() {
    if (!els.agentList || !els.agentsCount) return;
    if (!state.consoleAuth) {
      els.agentsCount.textContent = "0";
      const li = document.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbAgentsUnpaired");
      els.agentList.replaceChildren(li);
      return;
    }
    const agents = (
      (state.consoleSnapshot && Array.isArray(state.consoleSnapshot.agents) && state.consoleSnapshot.agents) ||
      []
    ).filter((a) => a && a.status === "online");
    els.agentsCount.textContent = String(agents.length);
    if (agents.length === 0) {
      const li = document.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbAgentsEmpty");
      els.agentList.replaceChildren(li);
      return;
    }
    const nodes = [];
    for (const ag of agents) {
      const li = document.createElement("li");
      li.className = ag.id === state.selectedAgentId ? "wb-item wb-item-active" : "wb-item";
      const row = document.createElement("div");
      row.className = "wb-item-row";
      const nameEl = document.createElement("span");
      nameEl.className = "wb-item-title";
      nameEl.textContent = ag.name || ag.id;
      const latched = rtcClient && rtcClient.isLatched(ag.id);
      const capsExt = Array.isArray(ag.capabilities_ext) ? ag.capabilities_ext : [];
      const disabledCap = capsExt.includes("webrtc_view_disabled");

      const statusBadge = document.createElement("span");
      statusBadge.className =
        latched || disabledCap
          ? "wb-badge wb-badge-warn"
          : ag.id === state.selectedAgentId && state.rtcStatus === "connected"
            ? "wb-badge wb-badge-ok"
            : "wb-badge";
      statusBadge.textContent =
        latched || disabledCap
          ? tr("wbRtcStateLatched")
          : `${ag.os || "host"} · ${ag.sandbox_tier || "sandbox"}`;
      row.append(nameEl, statusBadge);

      const actionRow = document.createElement("div");
      actionRow.className = "wb-item-row";
      const idSpan = document.createElement("span");
      idSpan.className = "wb-item-sub wb-mono";
      idSpan.textContent = ag.id;

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "wb-btn-xs wb-btn-primary";
      btn.textContent = latched ? tr("wbRtcRetryBtn") : tr("wbRtcConnectBtn");
      btn.addEventListener("click", () => {
        state.selectedAgentId = ag.id;
        if (rtcClient) {
          void rtcClient.connect(ag.id, { manual: true });
        }
      });
      actionRow.append(idSpan, btn);
      li.append(row, actionRow);
      nodes.push(li);
    }
    els.agentList.replaceChildren(...nodes);
  }

  function renderChatStream() {
    if (!els.chatStream || !els.degradedBanner) return;
    const snap = state.chatSnapshot;
    els.degradedBanner.hidden = !(snap && snap.degraded);

    const turns = (snap && Array.isArray(snap.turns) && snap.turns) || [];
    if (turns.length === 0) {
      const empty = document.createElement("div");
      empty.className = "wb-empty";
      empty.textContent = tr("wbChatEmpty");
      els.chatStream.replaceChildren(empty);
      return;
    }

    const cards = [];
    for (const turn of turns) {
      const article = document.createElement("article");
      article.className = turn.role === "user" ? "wb-turn wb-turn-user" : "wb-turn";
      const role = document.createElement("div");
      role.className = "wb-turn-role";
      role.textContent = turn.role === "user" ? tr("wbRoleUser") : tr("wbRoleModel");
      const body = renderMarkdownToFragment(document, turn.text, {
        openReaderLabel: tr("wbOpenReaderBtn"),
        onOpenArtifact: (art) => openReader(art),
      });
      article.append(role, body);
      cards.push(article);
    }
    els.chatStream.replaceChildren(...cards);
  }

  function renderReader() {
    if (!els.readerDrawer) return;
    const art = state.readerArtifact;
    if (!art) {
      els.readerDrawer.hidden = true;
      return;
    }
    els.readerDrawer.hidden = false;
    els.readerTitle.textContent = art.title || art.path || "artifact";
    els.readerLang.textContent = art.language || "markdown";

    const view = state.readerView;
    els.readerModeRendered.classList.toggle("active", view === "rendered");
    els.readerModeSource.classList.toggle("active", view === "source");
    els.readerModeSplit.classList.toggle("active", view === "split");

    const rawContent = art.content || (art.path ? `# ${art.path}` : "");
    els.readerRendered.hidden = view === "source";
    els.readerSource.hidden = view === "rendered";
    els.readerRendered.replaceChildren(renderMarkdownToFragment(document, rawContent));
    els.readerSource.textContent = rawContent;
  }

  function renderArtifacts() {
    if (!els.artifactsList || !els.artifactsCount) return;
    els.artifactsCount.textContent = String(state.artifacts.length);
    if (state.artifacts.length === 0) {
      const li = document.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbArtifactsEmpty");
      els.artifactsList.replaceChildren(li);
      return;
    }
    const items = [];
    for (const art of state.artifacts) {
      const li = document.createElement("li");
      li.className = "wb-item wb-item-clickable";
      const row = document.createElement("div");
      row.className = "wb-item-row";
      const title = document.createElement("span");
      title.className = "wb-item-title wb-mono";
      title.textContent = art.title;
      const badge = document.createElement("span");
      badge.className = art.isMarkdown ? "wb-badge wb-badge-ok" : "wb-badge";
      badge.textContent = art.language || "file";
      row.append(title, badge);
      li.append(row);
      li.addEventListener("click", () => openReader(art));
      items.push(li);
    }
    els.artifactsList.replaceChildren(...items);
  }

  function renderInspector() {
    if (!els.rtcBadge || !els.rtcRecords) return;
    const st = state.rtcStatus;
    if (st === "connected") {
      els.rtcBadge.className = "wb-badge wb-badge-ok";
      els.rtcBadge.textContent = tr("wbRtcStateConnected");
    } else if (st === "connecting") {
      els.rtcBadge.className = "wb-badge";
      els.rtcBadge.textContent = tr("wbRtcStateConnecting");
    } else if (st === "latched") {
      els.rtcBadge.className = "wb-badge wb-badge-warn";
      els.rtcBadge.textContent = tr("wbRtcStateLatched");
    } else if (st === "error") {
      els.rtcBadge.className = "wb-badge wb-badge-danger";
      els.rtcBadge.textContent = tr("wbRtcStateDisconnected");
    } else {
      els.rtcBadge.className = "wb-badge";
      els.rtcBadge.textContent = tr("wbRtcStateDisconnected");
    }

    els.rtcAgentLabel.textContent = state.selectedAgentId ? agentLabelById(state.selectedAgentId) : "-";
    els.btnRtcRetry.hidden = !(state.selectedAgentId && st !== "connected" && st !== "connecting");
    els.btnRtcDisconnect.hidden = !(st === "connected" || st === "connecting");

    const res = state.rtcData.resources;
    if (st === "connected" && res && typeof res === "object") {
      els.rtcResources.hidden = false;
      const pairs = [
        ["OS / Arch", `${res.os || "-"} / ${res.arch || "-"}`],
        ["CPU / Active", `${res.cpu_cores || "-"} cores · ${res.active_calls || 0} calls`],
        ["Max Mode", String(res.max_mode || "exec")],
        ["Sandbox", String(res.sandbox_tier || "-")],
      ];
      const cards = pairs.map(([label, val]) => {
        const c = document.createElement("div");
        c.className = "wb-res-card";
        const l = document.createElement("span");
        l.className = "wb-res-label";
        l.textContent = label;
        const v = document.createElement("span");
        v.className = "wb-res-val wb-mono";
        v.textContent = val;
        c.append(l, v);
        return c;
      });
      els.rtcResources.replaceChildren(...cards);
    } else {
      els.rtcResources.hidden = true;
      els.rtcResources.replaceChildren();
    }

    for (const btn of els.subtabBtns) {
      btn.classList.toggle("active", btn.dataset.subtab === state.activeSubtab);
    }

    if (st !== "connected") {
      const hint = document.createElement("div");
      hint.className = "wb-empty";
      hint.textContent = tr("wbRtcIdleHint");
      els.rtcRecords.replaceChildren(hint);
      return;
    }

    let rows = [];
    if (state.activeSubtab === "sessions") {
      rows = (state.rtcData.sessions || []).map((s) => ({
        title: s.repo || s.workspace_id || s.session_id,
        badge: s.status || "active",
        sub: `${s.branch || "main"} · ops=${s.op_count || 0} cmds=${s.cmd_count || 0} files=${s.file_count || 0}`,
      }));
    } else if (state.activeSubtab === "operations") {
      rows = (state.rtcData.operations || []).map((o) => ({
        title: o.tool || o.event || "op",
        badge: o.status || "ok",
        sub: `${o.workspace_id || "-"} · ${o.duration_ms ? `${o.duration_ms}ms` : ""}`,
      }));
    } else if (state.activeSubtab === "commands") {
      rows = (state.rtcData.commands || []).map((c) => ({
        title: c.argv_preview || c.runner || "cmd",
        badge: typeof c.exit_code === "number" ? `exit ${c.exit_code}` : c.status || "run",
        sub: `${c.workspace_id || "-"} · ${c.duration_ms ? `${c.duration_ms}ms` : ""}`,
      }));
    } else if (state.activeSubtab === "files") {
      rows = (state.rtcData.files || []).map((f) => ({
        title: f.path || "-",
        badge: f.access_kind || "read",
        sub: f.workspace_id || f.repo || "-",
      }));
    } else if (state.activeSubtab === "prs") {
      rows = (state.rtcData.pullRequests || []).map((p) => ({
        title: `${p.repo || ""} #${p.pr_number || ""}`.trim() || p.title || "PR",
        badge: p.status || "open",
        sub: p.title || p.branch || "-",
      }));
    } else if (state.activeSubtab === "logs") {
      rows = (state.rtcData.logs || []).map((l) => ({
        title: l.msg || l.message || "-",
        badge: l.level || "info",
        sub: l.time || l.timestamp || "",
      }));
    }

    if (rows.length === 0) {
      const empty = document.createElement("div");
      empty.className = "wb-empty";
      empty.textContent = tr("wbRtcEmptyRecords");
      els.rtcRecords.replaceChildren(empty);
      return;
    }

    const domRows = rows.slice(0, 60).map((r) => {
      const item = document.createElement("div");
      item.className = "wb-item";
      const top = document.createElement("div");
      top.className = "wb-item-row";
      const tEl = document.createElement("span");
      tEl.className = "wb-item-title wb-mono";
      tEl.textContent = r.title;
      const bEl = document.createElement("span");
      bEl.className = "wb-badge";
      bEl.textContent = r.badge;
      top.append(tEl, bEl);
      const sEl = document.createElement("div");
      sEl.className = "wb-item-sub wb-mono";
      sEl.textContent = r.sub;
      item.append(top, sEl);
      return item;
    });
    els.rtcRecords.replaceChildren(...domRows);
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
      renderAll();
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

    for (const btn of els.subtabBtns) {
      btn.addEventListener("click", () => {
        const sub = btn.dataset.subtab;
        if (SUBTABS.includes(sub)) {
          state.activeSubtab = sub;
          renderInspector();
        }
      });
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
        // Keep Console SSE active while Workbench is open, and subscribe to live DOM mirror frames.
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
      chrome.storage.onChanged.addListener((changes, areaName) => {
        if (areaName !== "local") return;
        if (changes[STORAGE_KEYS.settings]) {
          state.settings = normalizeSettings(changes[STORAGE_KEYS.settings].newValue);
        }
        if (changes[STORAGE_KEYS.conversations]) {
          state.conversations = normalizeConversations(changes[STORAGE_KEYS.conversations].newValue);
        }
        if (changes[STORAGE_KEYS.consoleAuth]) {
          state.consoleAuth = changes[STORAGE_KEYS.consoleAuth].newValue || null;
          if (!state.consoleAuth && rtcClient) {
            void rtcClient.disconnect("console_disconnected");
          }
        }
        if (changes[STORAGE_KEYS.consoleSnapshot]) {
          state.consoleSnapshot = changes[STORAGE_KEYS.consoleSnapshot].newValue || null;
        }
        renderAll();
      });
    }

    bindEvents();
    renderAll();
    await refreshGeminiTabs(preferredCid);
  }

  void init();
})();
