(function registerSidePanelPolicyRender() {
  "use strict";

  function create(ctx) {
    const {
      i18nMod,
      state,
      els,
      toolSummary,
      TOOLS,
      VALID_TIERS,
      VALID_MODES,
      VALID_TOOL_SCOPES,
      CONV_MODES,
      MODE_PRESETS,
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
      createModeButtonClass,
    } = ctx;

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


    return { renderPolicy, renderTiers, formatTime, renderHistory, renderSettings, renderConsole };
  }

  globalThis.GraftSidePanelRenderPolicy = { create };
})();
