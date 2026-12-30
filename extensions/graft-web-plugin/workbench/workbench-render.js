(function initGraftWorkbenchRender(root) {
  "use strict";

  // Pure DOM rendering helpers for Antigravity Three-Pane Workbench (v0.3.x).
  // Strictly MV3 CSP safe: zero innerHTML, zero inline styles, zero framework dependencies.
  function queryWorkbenchElements(doc) {
    return {
      modeBar: doc.getElementById("wb-mode-bar"),
      btnSync: doc.getElementById("wb-btn-sync"),
      btnFocusTab: doc.getElementById("wb-btn-focus-tab"),
      btnLang: doc.getElementById("wb-btn-lang"),
      toastRegion: doc.getElementById("wb-toast-region"),
      convsCount: doc.getElementById("wb-convs-count"),
      convList: doc.getElementById("wb-conv-list"),
      agentsCount: doc.getElementById("wb-agents-count"),
      agentList: doc.getElementById("wb-agent-list"),
      degradedBanner: doc.getElementById("wb-dom-degraded-banner"),
      chatStream: doc.getElementById("wb-chat-stream"),
      readerDrawer: doc.getElementById("wb-reader-drawer"),
      readerTitle: doc.getElementById("wb-reader-title"),
      readerLang: doc.getElementById("wb-reader-lang"),
      readerModeRendered: doc.getElementById("wb-reader-mode-rendered"),
      readerModeSource: doc.getElementById("wb-reader-mode-source"),
      readerModeSplit: doc.getElementById("wb-reader-mode-split"),
      readerClose: doc.getElementById("wb-reader-close"),
      readerRendered: doc.getElementById("wb-reader-rendered"),
      readerSource: doc.getElementById("wb-reader-source"),
      promptForm: doc.getElementById("wb-prompt-form"),
      promptInput: doc.getElementById("wb-prompt-input"),
      btnDraft: doc.getElementById("wb-btn-draft"),
      btnSend: doc.getElementById("wb-btn-send"),
      feedback: doc.getElementById("wb-feedback"),
      prioritySection: doc.getElementById("wb-priority-section"),
      priorityCount: doc.getElementById("wb-priority-count"),
      priorityList: doc.getElementById("wb-priority-list"),
      artifactsCount: doc.getElementById("wb-artifacts-count"),
      artifactsList: doc.getElementById("wb-artifacts-list"),
      rtcBadge: doc.getElementById("wb-rtc-badge"),
      rtcAgentLabel: doc.getElementById("wb-rtc-agent-label"),
      btnRtcRetry: doc.getElementById("wb-btn-rtc-retry"),
      btnRtcDisconnect: doc.getElementById("wb-btn-rtc-disconnect"),
      rtcResources: doc.getElementById("wb-rtc-resources"),
      subtabBtns: Array.from(doc.querySelectorAll(".wb-subtab")),
      rtcRecords: doc.getElementById("wb-rtc-records"),
    };
  }

  function applyStaticI18n(doc, els, loc, tr) {
    doc.documentElement.lang = loc;
    for (const el of doc.querySelectorAll("[data-i18n]")) {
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

  function mergeArtifacts(chatSnapshot, rtcFiles, extractArtifactsFromTurns) {
    const turns = (chatSnapshot && Array.isArray(chatSnapshot.turns) && chatSnapshot.turns) || [];
    const fromTurns = extractArtifactsFromTurns(turns);
    const seenPaths = new Set(fromTurns.filter((a) => a.path).map((a) => a.path));
    const fromRTCFiles = [];
    for (const f of rtcFiles || []) {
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
    return [...fromTurns, ...fromRTCFiles].slice(0, 80);
  }

  function bindSubtabControls(subtabBtns, validSubtabs, onSelectSubtab) {
    for (let idx = 0; idx < subtabBtns.length; idx += 1) {
      const btn = subtabBtns[idx];
      btn.addEventListener("click", () => {
        const sub = btn.dataset.subtab;
        if (validSubtabs.includes(sub)) {
          onSelectSubtab(sub);
        }
      });
      btn.addEventListener("keydown", (event) => {
        let nextIdx = -1;
        if (event.key === "ArrowRight") nextIdx = (idx + 1) % subtabBtns.length;
        else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + subtabBtns.length) % subtabBtns.length;
        else if (event.key === "Home") nextIdx = 0;
        else if (event.key === "End") nextIdx = subtabBtns.length - 1;
        if (nextIdx < 0) return;
        event.preventDefault();
        const target = subtabBtns[nextIdx];
        const sub = target && target.dataset && target.dataset.subtab;
        if (validSubtabs.includes(sub)) {
          onSelectSubtab(sub);
          if (typeof target.focus === "function") target.focus();
        }
      });
    }
  }

  function bindKeyboardActivatable(el, onActivate) {
    el.setAttribute("tabindex", "0");
    el.setAttribute("role", "button");
    el.addEventListener("click", onActivate);
    el.addEventListener("keydown", (event) => {
      if (!event || (event.key !== "Enter" && event.key !== " ")) return;
      if (typeof event.preventDefault === "function") event.preventDefault();
      onActivate();
    });
  }

  function showFloatingToast(doc, toastRegion, { tone = "warn", title, body, tr, autoDismissMs = 8000 }) {
    if (!toastRegion) return;
    const toast = doc.createElement("div");
    toast.className = tone === "danger" ? "wb-toast wb-toast-danger" : "wb-toast wb-toast-warn";

    const copy = doc.createElement("div");
    copy.className = "wb-toast-copy";
    const titleEl = doc.createElement("div");
    titleEl.className = "wb-toast-title";
    titleEl.textContent = title || "";
    const bodyEl = doc.createElement("div");
    bodyEl.className = "wb-toast-body";
    bodyEl.textContent = body || "";
    copy.append(titleEl, bodyEl);

    const closeBtn = doc.createElement("button");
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
    timer = setTimeout(removeToast, autoDismissMs);

    toast.append(copy, closeBtn);
    toastRegion.append(toast);
    while (toastRegion.children.length > 4) {
      toastRegion.removeChild(toastRegion.children[0]);
    }
  }

  function renderModeBar(doc, container, { validModes, activeMode, hasTarget, tr, onSelectMode }) {
    if (!container) return;
    const nodes = [];
    const modeKeys = {
      review: "modeReview",
      ask: "modeAsk",
      auto: "modeAuto",
      turbo: "modeTurbo",
    };
    for (const m of validModes) {
      const btn = doc.createElement("button");
      btn.type = "button";
      const isActive = m === activeMode;
      let cls = "wb-mode-chip";
      if (isActive) {
        if (m === "turbo") cls += " active-turbo";
        else if (m === "review") cls += " active-review";
        else cls += " active";
      }
      btn.className = cls;
      btn.disabled = !hasTarget;
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
      btn.textContent = tr(modeKeys[m]);
      btn.addEventListener("click", () => {
        if (!btn.disabled) {
          void onSelectMode(m);
        }
      });
      nodes.push(btn);
    }
    container.replaceChildren(...nodes);
  }

  function renderConversationsList(doc, { convList, convsCount, geminiTabs, selectedTabId, tr, onSelectTab }) {
    if (!convList || !convsCount) return;
    convsCount.textContent = String(geminiTabs.length);
    if (geminiTabs.length === 0) {
      const li = doc.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbConvsEmpty");
      convList.replaceChildren(li);
      return;
    }
    const items = [];
    for (const tab of geminiTabs) {
      const li = doc.createElement("li");
      const isSelected = tab.tabId === selectedTabId;
      li.className = isSelected
        ? "wb-item wb-item-clickable wb-item-active"
        : "wb-item wb-item-clickable";
      li.setAttribute("aria-current", isSelected ? "true" : "false");
      const row = doc.createElement("div");
      row.className = "wb-item-row";
      const title = doc.createElement("span");
      title.className = "wb-item-title";
      title.textContent = tab.title || (tab.isDraft ? tr("draftConvTitle") : tr("convUntitled"));
      const badge = doc.createElement("span");
      badge.className = "wb-badge";
      badge.textContent = tab.cid ? tab.cid.slice(0, 8) : "draft";
      row.append(title, badge);

      const sub = doc.createElement("div");
      sub.className = "wb-item-sub wb-mono";
      sub.textContent = tab.url;
      li.append(row, sub);
      bindKeyboardActivatable(li, () => onSelectTab(tab));
      items.push(li);
    }
    convList.replaceChildren(...items);
  }

  function renderAgentsList(
    doc,
    { agentList, agentsCount, consoleAuth, consoleSnapshot, selectedAgentId, rtcStatus, rtcClient, tr, onConnectAgent },
  ) {
    if (!agentList || !agentsCount) return;
    if (!consoleAuth) {
      agentsCount.textContent = "0";
      const li = doc.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbAgentsUnpaired");
      agentList.replaceChildren(li);
      return;
    }
    const agents = (
      (consoleSnapshot && Array.isArray(consoleSnapshot.agents) && consoleSnapshot.agents) ||
      []
    ).filter((a) => a && a.status === "online");
    agentsCount.textContent = String(agents.length);
    if (agents.length === 0) {
      const li = doc.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbAgentsEmpty");
      agentList.replaceChildren(li);
      return;
    }
    const nodes = [];
    for (const ag of agents) {
      const li = doc.createElement("li");
      li.className = ag.id === selectedAgentId ? "wb-item wb-item-active" : "wb-item";
      const row = doc.createElement("div");
      row.className = "wb-item-row";
      const nameEl = doc.createElement("span");
      nameEl.className = "wb-item-title";
      nameEl.textContent = ag.name || ag.id;
      const latched = rtcClient && rtcClient.isLatched(ag.id);
      const capsExt = Array.isArray(ag.capabilities_ext) ? ag.capabilities_ext : [];
      const disabledCap = capsExt.includes("webrtc_view_disabled");

      const statusBadge = doc.createElement("span");
      statusBadge.className =
        latched || disabledCap
          ? "wb-badge wb-badge-warn"
          : ag.id === selectedAgentId && rtcStatus === "connected"
            ? "wb-badge wb-badge-ok"
            : "wb-badge";
      statusBadge.textContent =
        latched || disabledCap
          ? tr("wbRtcStateLatched")
          : `${ag.os || "host"} · ${ag.sandbox_tier || "sandbox"}`;
      row.append(nameEl, statusBadge);

      const actionRow = doc.createElement("div");
      actionRow.className = "wb-item-row";
      const idSpan = doc.createElement("span");
      idSpan.className = "wb-item-sub wb-mono";
      idSpan.textContent = ag.id;

      const btn = doc.createElement("button");
      btn.type = "button";
      btn.className = "wb-btn-xs wb-btn-primary";
      btn.textContent = latched || disabledCap ? tr("wbRtcRetryBtn") : tr("wbRtcConnectBtn");
      btn.addEventListener("click", () => onConnectAgent(ag.id));
      actionRow.append(idSpan, btn);
      li.append(row, actionRow);
      nodes.push(li);
    }
    agentList.replaceChildren(...nodes);
  }

  function renderChatStream(
    doc,
    { chatStream, degradedBanner, chatSnapshot, tr, renderMarkdownToFragment, onOpenArtifact },
  ) {
    if (!chatStream || !degradedBanner) return;
    degradedBanner.hidden = !(chatSnapshot && chatSnapshot.degraded);

    const turns = (chatSnapshot && Array.isArray(chatSnapshot.turns) && chatSnapshot.turns) || [];
    if (turns.length === 0) {
      const empty = doc.createElement("div");
      empty.className = "wb-empty";
      empty.textContent = tr("wbChatEmpty");
      chatStream.replaceChildren(empty);
      return;
    }

    const cards = [];
    for (const turn of turns) {
      const article = doc.createElement("article");
      article.className = turn.role === "user" ? "wb-turn wb-turn-user" : "wb-turn";
      const role = doc.createElement("div");
      role.className = "wb-turn-role";
      role.textContent = turn.role === "user" ? tr("wbRoleUser") : tr("wbRoleModel");
      const body = renderMarkdownToFragment(doc, turn.text, {
        openReaderLabel: tr("wbOpenReaderBtn"),
        onOpenArtifact,
      });
      article.append(role, body);
      cards.push(article);
    }
    chatStream.replaceChildren(...cards);
  }

  function renderReader(doc, els, { readerArtifact, readerView, renderMarkdownToFragment }) {
    if (!els.readerDrawer) return;
    if (!readerArtifact) {
      els.readerDrawer.hidden = true;
      return;
    }
    els.readerDrawer.hidden = false;
    els.readerTitle.textContent = readerArtifact.title || readerArtifact.path || "artifact";
    els.readerLang.textContent = readerArtifact.language || "markdown";

    els.readerModeRendered.classList.toggle("active", readerView === "rendered");
    els.readerModeSource.classList.toggle("active", readerView === "source");
    els.readerModeSplit.classList.toggle("active", readerView === "split");

    const rawContent = readerArtifact.content || (readerArtifact.path ? `# ${readerArtifact.path}` : "");
    els.readerRendered.hidden = readerView === "source";
    els.readerSource.hidden = readerView === "rendered";
    els.readerRendered.replaceChildren(renderMarkdownToFragment(doc, rawContent));
    els.readerSource.textContent = rawContent;
  }

  function renderArtifacts(doc, { artifactsList, artifactsCount, artifacts, tr, onOpenArtifact }) {
    if (!artifactsList || !artifactsCount) return;
    artifactsCount.textContent = String(artifacts.length);
    if (artifacts.length === 0) {
      const li = doc.createElement("li");
      li.className = "wb-empty";
      li.textContent = tr("wbArtifactsEmpty");
      artifactsList.replaceChildren(li);
      return;
    }
    const items = [];
    for (const art of artifacts) {
      const li = doc.createElement("li");
      li.className = "wb-item wb-item-clickable";
      const row = doc.createElement("div");
      row.className = "wb-item-row";
      const title = doc.createElement("span");
      title.className = "wb-item-title wb-mono";
      title.textContent = art.title;
      const badge = doc.createElement("span");
      badge.className = art.isMarkdown ? "wb-badge wb-badge-ok" : "wb-badge";
      badge.textContent = art.language || "file";
      row.append(title, badge);
      li.append(row);
      bindKeyboardActivatable(li, () => onOpenArtifact(art));
      items.push(li);
    }
    artifactsList.replaceChildren(...items);
  }

  function renderInspector(
    doc,
    els,
    { rtcStatus, selectedAgentId, rtcData, activeSubtab, consoleSnapshot, agentLabelById, tr, consoleActionHandlers, wbPortMod },
  ) {
    if (els.prioritySection && els.priorityList && els.priorityCount) {
      const priorityNodes = wbPortMod.buildPriorityActionNodes(doc, consoleSnapshot, tr, consoleActionHandlers);
      els.priorityCount.textContent = String(priorityNodes.length);
      els.prioritySection.hidden = priorityNodes.length === 0;
      els.priorityList.replaceChildren(...priorityNodes);
    }

    if (!els.rtcBadge || !els.rtcRecords) return;
    if (rtcStatus === "connected") {
      els.rtcBadge.className = "wb-badge wb-badge-ok";
      els.rtcBadge.textContent = tr("wbRtcStateConnected");
    } else if (rtcStatus === "connecting") {
      els.rtcBadge.className = "wb-badge";
      els.rtcBadge.textContent = tr("wbRtcStateConnecting");
    } else if (rtcStatus === "latched") {
      els.rtcBadge.className = "wb-badge wb-badge-warn";
      els.rtcBadge.textContent = tr("wbRtcStateLatched");
    } else if (rtcStatus === "error") {
      els.rtcBadge.className = "wb-badge wb-badge-danger";
      els.rtcBadge.textContent = tr("wbRtcStateDisconnected");
    } else {
      els.rtcBadge.className = "wb-badge";
      els.rtcBadge.textContent = tr("wbRtcStateDisconnected");
    }

    els.rtcAgentLabel.textContent = selectedAgentId ? agentLabelById(selectedAgentId) : "-";
    els.btnRtcRetry.hidden = !(selectedAgentId && rtcStatus !== "connected" && rtcStatus !== "connecting");
    els.btnRtcDisconnect.hidden = !(rtcStatus === "connected" || rtcStatus === "connecting");

    const pairs = rtcStatus === "connected" ? wbPortMod.buildResourcePairs(rtcData.resources) : [];
    if (pairs.length > 0) {
      els.rtcResources.hidden = false;
      const cards = pairs.map(([label, val]) => {
        const c = doc.createElement("div");
        c.className = "wb-res-card";
        const l = doc.createElement("span");
        l.className = "wb-res-label";
        l.textContent = label;
        const v = doc.createElement("span");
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
      const isActive = btn.dataset.subtab === activeSubtab;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-selected", isActive ? "true" : "false");
      btn.setAttribute("tabindex", isActive ? "0" : "-1");
      if (isActive && btn.id) {
        els.rtcRecords.setAttribute("aria-labelledby", btn.id);
      }
    }

    if (rtcStatus !== "connected") {
      const snapNodes = wbPortMod.buildSnapshotFallbackNodes(doc, consoleSnapshot, tr, consoleActionHandlers, {
        includePriority: false,
      });
      if (snapNodes.length > 0) {
        els.rtcRecords.replaceChildren(...snapNodes);
        return;
      }
      const hint = doc.createElement("div");
      hint.className = "wb-empty";
      hint.textContent = tr("wbRtcIdleHint");
      els.rtcRecords.replaceChildren(hint);
      return;
    }

    const rows = wbPortMod.buildRecordRows(activeSubtab, rtcData);
    if (rows.length === 0) {
      const empty = doc.createElement("div");
      empty.className = "wb-empty";
      empty.textContent = tr("wbRtcEmptyRecords");
      els.rtcRecords.replaceChildren(empty);
      return;
    }

    const domRows = rows.slice(0, 60).map((r) => {
      const item = doc.createElement("div");
      item.className = "wb-item";
      const top = doc.createElement("div");
      top.className = "wb-item-row";
      const tEl = doc.createElement("span");
      tEl.className = "wb-item-title wb-mono";
      tEl.textContent = r.title;
      const bEl = doc.createElement("span");
      bEl.className = "wb-badge";
      bEl.textContent = r.badge;
      top.append(tEl, bEl);
      const sEl = doc.createElement("div");
      sEl.className = "wb-item-sub wb-mono";
      sEl.textContent = r.sub;
      item.append(top, sEl);
      return item;
    });
    els.rtcRecords.replaceChildren(...domRows);
  }

  const exported = Object.freeze({
    queryWorkbenchElements,
    applyStaticI18n,
    mergeArtifacts,
    bindSubtabControls,
    bindKeyboardActivatable,
    showFloatingToast,
    renderModeBar,
    renderConversationsList,
    renderAgentsList,
    renderChatStream,
    renderReader,
    renderArtifacts,
    renderInspector,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.GraftWorkbenchRender = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
