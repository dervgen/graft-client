(function registerSidePanelTasksRender() {
  "use strict";

  function create(ctx) {
    const {
      state,
      els,
      VALID_MODES,
      CONV_MODES,
      MODE_PRESETS,
      STORAGE_KEYS,
      sanitizeConversationTitle,
      resolveEffectivePolicy,
      tr,
      modeShortLabel,
      modeLongLabel,
      modeDescLabel,
      setFeedback,
      updateSettings,
      sendRuntimeMessage,
      nextWatchedForMode,
      createModeButtonClass,
    } = ctx;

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


    return { renderActiveConversation, renderConversationsList };
  }

  globalThis.GraftSidePanelRenderTasks = { create };
})();
