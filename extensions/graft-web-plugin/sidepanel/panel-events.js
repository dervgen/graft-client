(function registerSidePanelEvents() {
  "use strict";

  function bind(ctx) {
    const {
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
      render,
      renderActiveConversation,
      renderConversationsList,
      renderPolicy,
      renderTiers,
      renderHistory,
      renderSettings,
      renderConsole,
    } = ctx;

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
          if (armedTimers.clear !== null) clearTimeout(armedTimers.clear);
          armedTimers.clear = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
        } else if (timerRefName === "disconnect") {
          if (armedTimers.disconnect !== null) clearTimeout(armedTimers.disconnect);
          armedTimers.disconnect = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
        } else {
          if (armedTimers.reset !== null) clearTimeout(armedTimers.reset);
          armedTimers.reset = setTimeout(() => disarmConfirm(btn, labelKey, timerRefName), 3000);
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


    bindEvents();
  }

  globalThis.GraftSidePanelEvents = { bind };
})();
