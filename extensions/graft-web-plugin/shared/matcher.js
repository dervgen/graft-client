(function initWebAntigravityMatcher(root) {
  "use strict";

  const toolsMod =
    typeof module !== "undefined" && module.exports && typeof require === "function"
      ? require("./tools.js")
      : root.WebAntigravityTools;
  const modesMod =
    typeof module !== "undefined" && module.exports && typeof require === "function"
      ? require("./modes.js")
      : root.WebAntigravityModes;

  if (!toolsMod || !modesMod) {
    throw new Error("WebAntigravityTools and WebAntigravityModes must be loaded before matcher");
  }

  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  // Precompile exact snake_case and MCP annotation title (incl. altTitles) matchers for all 77 static tools.
  const TOOL_PATTERNS = toolsMod.ALL_STATIC_TOOLS.map((tool) => {
    const nameRe = new RegExp(`(?<![a-z0-9_])${escapeRegExp(tool.name)}(?![a-z0-9_])`, "i");
    const allTitles = [tool.title, ...(Array.isArray(tool.altTitles) ? tool.altTitles : [])];
    const titleRes = allTitles
      .filter((t) => typeof t === "string" && t.trim())
      .map((t) => {
        const titleWords = t.trim().split(/\s+/).map(escapeRegExp).join("\\s+");
        return new RegExp(`(?<![a-z0-9_])${titleWords}(?![a-z0-9_])`, "i");
      });
    return { tool, nameRe, titleRes };
  });

  const EXT_TOOL_SCAN_RE = /(?<![a-z0-9_])(ext_[a-z0-9][a-z0-9_-]{0,31}_[a-z0-9][a-z0-9_-]{0,63})(?![a-z0-9_])/gi;

  // Imperative tool-call clause scanner to catch unregistered snake_case tool names even in mixed multi-tool prompts.
  const CALL_CLAUSE_RE =
    /(?:\b(?:call|run|execute|invoke|use|tool|tools|action|actions)\b|调用|調用|运行|運行|执行|執行|使用工具)\s*[:：]?\s*([A-Za-z0-9_,\s/&、和与與"“”'‘’`「」『』()（）-]{3,160})/giu;
  const SNAKE_TOKEN_RE = /(?<![a-z0-9_./\\-])([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?![a-z0-9_./\\-])/gi;
  const NON_TOOL_SNAKE_TOKENS = new Set([
    "workspace_id",
    "workdir_id",
    "worktree_id",
    "agent_id",
    "session_id",
    "call_id",
    "task_id",
    "approval_id",
    "proposal_id",
    "pull_number",
    "issue_number",
    "base_ref",
    "head_ref",
    "head_sha",
    "commit_id",
    "commit_message",
    "file_path",
    "artifact_path",
    "dry_run",
    "read_only",
    "force_new",
    "switch_workspace",
    "preflight_only",
    "wait_seconds",
    "timeout_seconds",
    "label_selector",
    "max_mode",
    "sandbox_tier",
    "risk_tier",
    "auto_gc",
    "mcp_session",
    "user_id",
    "repo_url",
    "default_branch",
  ]);

  const NEGATIVE_WORDS_RE =
    /(?:^|\b)(?:deny|decline|disallow|reject|refuse|block|cancel|never|don['’]t|do\s+not)(?:\b|$)|拒绝|拒絕|不允许|不允許|不予允许|不予允許|不同意|取消|暂不|暫不|阻止|从不|從不|绝不|絕不/i;

  const NEGATIVE_BUTTON_RE =
    /^(?:deny|decline|don['’]t\s+allow|do\s+not\s+allow|disallow|reject|cancel|not\s+now|block|refuse|no\s+thanks|拒绝|拒絕|不允许|不允許|不予允许|不予允許|取消|暂不|暫不|阻止|不同意|拒绝一次|拒絕一次)$/i;

  const NON_DENY_DISMISS_RE =
    /\b(?:don['’]t|do\s+not|never)\s+(?:ask|show|remind)\b|不再提示|不再询问|不再詢問|不要再提示|不要再询问|不要再詢問/iu;

  const ALWAYS_ALLOW_BUTTON_RE =
    /^(?:(?:always\s+allow|allow\s+always|always\s+approve)(?:\s+[\p{L}\p{N}_.:/"'‘’“”「」『』()（）-]+){0,8}|(?:在此对话中|在此對話中|当前对话|當前對話)?\s*(?:始终允许|始終允許|总是允许|總是允許|永久允许|永久允許|一直允许|一直允許|始终同意|始終同意|总是同意|總是同意|始终批准|始終批准)(?:\s*[\p{L}\p{N}_.:/"'‘’“”「」『』()（）-]+){0,8})$/iu;

  const INVISIBLE_CHARS_RE = /[\p{Cf}\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0\ufe00-\ufe0f\u2800]/gu;

  const ALWAYS_ALLOW_OVERBROAD_TOKEN_RE =
    /(?:^|[^a-z0-9_])(?:all|everything|anything|any|always|forever|permanently|global|globally|apps|tools)(?:$|[^a-z0-9_])|所有|全部|任何|一切|永久|全局/iu;

  const NEUTRAL_BUTTON_SUFFIX_RE =
    /^(?:this\s+action|this\s+tool|once|(?:in|for)\s+this\s+(?:session|chat|conversation)|此操作|该操作|該操作|本操作|此工具|该工具|該工具|本次|此会话|此會話|此对话|此對話|当前对话|當前對話|在此对话中|在此對話中)?$/iu;

  const SINGLE_ALLOW_BUTTON_RE =
    /^(?:(?:allow|allow\s+once|allow\s+this\s+time|approve|accept)(?:\s+(?:once|this\s+time|this\s+action|this\s+tool))?|(?:允许|允許|允许一次|允許一次|仅允许一次|僅允許一次|仅本次允许|僅本次允許|本次允许|本次允許|同意|批准)(?:\s*(?:一次|本次|此操作|该操作|該操作|此工具|该工具|該工具))?)$/iu;

  const DIALOG_APPROVAL_HINT_RE =
    /(?:allow|approve|permission|tool|mcp|connected\s+app|run|execute|access|允许|允許|授权|授權|批准|权限|權限|工具|应用|應用|调用|調用|执行|執行)/i;

  const MAX_CARD_TEXT_LENGTH = 2500;

  function normalizeLabel(raw) {
    if (typeof raw !== "string") return "";
    return raw
      .replace(INVISIBLE_CHARS_RE, "")
      .replace(/\s+/g, " ")
      .replace(/^[:：.\-–—•·\s]+|[:：.。!！\s]+$/g, "")
      .trim();
  }

  const APP_NAME_RE_CACHE = new Map();
  const MAX_APP_NAME_CACHE = 64;

  function getAppNameRegex(name) {
    let re = APP_NAME_RE_CACHE.get(name);
    if (!re) {
      if (APP_NAME_RE_CACHE.size >= MAX_APP_NAME_CACHE) {
        APP_NAME_RE_CACHE.clear();
      }
      re = new RegExp(`(?<![a-z0-9_./\\\\-])${escapeRegExp(name)}(?![a-z0-9_./\\\\-])`, "i");
      APP_NAME_RE_CACHE.set(name, re);
    }
    return re;
  }

  function classifyButtonLabel(raw) {
    const label = normalizeLabel(raw);
    if (!label || label.length > 64) {
      return "none";
    }
    // Avoid treating tip-dismiss labels ("Don't ask again") as either a deny sibling or an allow button.
    if (NON_DENY_DISMISS_RE.test(label)) {
      return "none";
    }
    if (NEGATIVE_BUTTON_RE.test(label) || NEGATIVE_WORDS_RE.test(label)) {
      return "negative";
    }
    if (ALWAYS_ALLOW_BUTTON_RE.test(label)) {
      return "always";
    }
    if (SINGLE_ALLOW_BUTTON_RE.test(label)) {
      return "single";
    }
    return "none";
  }

  function matchAppNames(text, appNames) {
    if (!text || !Array.isArray(appNames)) return [];
    const matched = [];
    for (const rawName of appNames) {
      const name = typeof rawName === "string" ? rawName.trim() : "";
      if (!name) continue;
      const isAscii = /^[\x20-\x7e]+$/.test(name);
      if (isAscii) {
        if (getAppNameRegex(name).test(text)) matched.push(name);
      } else if (text.includes(name)) {
        matched.push(name);
      }
    }
    return [...new Set(matched)];
  }

  function matchTools(text, options = {}) {
    if (!text) return [];
    const found = [];
    const seenNames = new Set();
    const settings = options && options.settings;
    const syncedPluginTools = options && options.syncedPluginTools;
    const sandboxTier =
      options &&
      options.activeAgentSandboxTier &&
      (!settings || settings.escalateUnsandboxedExec !== false)
        ? options.activeAgentSandboxTier
        : "";

    for (const entry of TOOL_PATTERNS) {
      const hitName = entry.nameRe.test(text);
      const hitTitle = !hitName && entry.titleRes.some((re) => re.test(text));
      if (hitName || hitTitle) {
        if (seenNames.has(entry.tool.name)) continue;
        seenNames.add(entry.tool.name);
        const effTier = sandboxTier
          ? toolsMod.effectiveRiskTierForSandbox(entry.tool.name, entry.tool.tier, sandboxTier)
          : entry.tool.tier;
        found.push(effTier === entry.tool.tier ? entry.tool : { ...entry.tool, tier: effTier });
      }
    }

    EXT_TOOL_SCAN_RE.lastIndex = 0;
    let m;
    while ((m = EXT_TOOL_SCAN_RE.exec(text)) !== null) {
      const extName = m[1];
      if (seenNames.has(extName)) continue;
      const resolved = toolsMod.resolveExtPluginTool(extName, settings, syncedPluginTools);
      if (resolved) {
        seenNames.add(resolved.name);
        found.push(resolved);
      }
    }
    return found;
  }

  function findUnknownToolTokens(text, matchedTools, matchedApps) {
    if (!text) return [];
    const knownMatched = new Set((matchedTools || []).map((t) => t.name.toLowerCase()));
    const appSet = new Set(
      (matchedApps || [])
        .filter((a) => typeof a === "string")
        .map((a) => a.trim().toLowerCase()),
    );
    const unknown = [];
    const seen = new Set();
    CALL_CLAUSE_RE.lastIndex = 0;
    let clauseMatch;
    while ((clauseMatch = CALL_CLAUSE_RE.exec(text)) !== null) {
      const segment = clauseMatch[1] || "";
      SNAKE_TOKEN_RE.lastIndex = 0;
      let tokMatch;
      while ((tokMatch = SNAKE_TOKEN_RE.exec(segment)) !== null) {
        const token = tokMatch[1].toLowerCase();
        if (seen.has(token)) continue;
        if (knownMatched.has(token) || appSet.has(token)) continue;
        if (toolsMod.ALL_STATIC_TOOLS_BY_NAME[token] || toolsMod.isExtToolName(token)) continue;
        if (NON_TOOL_SNAKE_TOKENS.has(token)) continue;
        seen.add(token);
        unknown.push(tokMatch[1]);
      }
    }
    return unknown;
  }

  function isToolAllowed(tool, effectiveSettings) {
    if (!tool || !effectiveSettings) return false;
    if (effectiveSettings.reviewMode) return false;
    if (Object.hasOwn(effectiveSettings.toolOverrides || {}, tool.name)) {
      return effectiveSettings.toolOverrides[tool.name] === true;
    }
    return Boolean(
      effectiveSettings.tiers &&
        Object.hasOwn(effectiveSettings.tiers, tool.tier) &&
        effectiveSettings.tiers[tool.tier],
    );
  }

  function highestRiskTier(tools) {
    let best = null;
    let bestRank = 0;
    for (const tool of tools) {
      const rank = Object.hasOwn(toolsMod.TIER_RANK, tool.tier) ? toolsMod.TIER_RANK[tool.tier] : 0;
      if (rank > bestRank) {
        bestRank = rank;
        best = tool.tier;
      }
    }
    return best;
  }

  function classifyButtons(buttons) {
    const negative = [];
    const alwaysAllow = [];
    const singleAllow = [];
    for (const btn of buttons || []) {
      const kind = classifyButtonLabel(btn && btn.label);
      if (kind === "negative") negative.push(btn);
      else if (kind === "always") alwaysAllow.push(btn);
      else if (kind === "single") singleAllow.push(btn);
    }
    return { negative, alwaysAllow, singleAllow };
  }

  function extractAlwaysAllowSuffix(raw) {
    const label = normalizeLabel(raw);
    const mEn = label.match(/^(?:always\s+allow|allow\s+always|always\s+approve)\s+(.+)$/i);
    if (mEn) return mEn[1].trim();
    const mZhPre = label.match(/^(?:在此对话中|在此對話中|当前对话|當前對話)\s*(?:始终允许|始終允許|总是允许|總是允許|永久允许|永久允許|一直允许|一直允許|始终同意|始終同意|始终批准|始終批准)\s*(.*)$/u);
    if (mZhPre) return (mZhPre[1] || "").trim();
    const mZh = label.match(/^(?:始终允许|始終允許|总是允许|總是允許|永久允许|永久允許|一直允许|一直允許|始终同意|始終同意|始终批准|始終批准)\s*(.+)$/u);
    if (mZh) return mZh[1].trim();
    return "";
  }

  function isScopedAlwaysAllowButton(rawLabel, matchedApps, matchedTools, options = {}) {
    const suffix = extractAlwaysAllowSuffix(rawLabel);
    if (!suffix) return true;
    if (ALWAYS_ALLOW_OVERBROAD_TOKEN_RE.test(suffix)) return false;
    if (NEUTRAL_BUTTON_SUFFIX_RE.test(suffix)) return true;

    // Check tools first so "Always allow graft and github_merge_pr" cannot pass via app-name match alone.
    const suffixTools = matchTools(suffix, options);
    const allowAppWideAlways = Boolean(options && options.allowAppWideAlways);
    if (suffixTools.length === 0) {
      if (!allowAppWideAlways) return false;
      // Only allow bare app-wide suffix when explicitly opted in and suffix strips down solely to matched app + neutral words.
      let appRem = suffix;
      for (const appName of matchedApps || []) {
        const cleanApp = typeof appName === "string" ? appName.trim() : "";
        if (!cleanApp) continue;
        if (/^[\x20-\x7e]+$/.test(cleanApp)) {
          appRem = appRem.replace(
            new RegExp(`(?<![a-z0-9_.-])${escapeRegExp(cleanApp)}(?![a-z0-9_.-])`, "ig"),
            " ",
          );
        } else {
          appRem = appRem.split(cleanApp).join(" ");
        }
      }
      appRem = appRem
        .replace(/(?<![a-z0-9_])(?:in|for|this|chat|conversation|session)(?![a-z0-9_])/ig, " ")
        .replace(/此对话|此對話|当前对话|當前對話|此会话|此會話|的/g, " ")
        .replace(/[\s,&+/·:：\-–—.'"“”‘’「」『』()（）]+/g, "")
        .trim();
      return appRem === "";
    }
    for (const st of suffixTools) {
      if (!matchedTools.some((mt) => mt.name === st.name)) {
        return false;
      }
    }

    // Strip matched tool names/titles, matched app names, and neutral connectors; reject any leftover words.
    let remainder = suffix;
    for (const mt of matchedTools) {
      remainder = remainder.replace(new RegExp(`(?<![a-z0-9_])${escapeRegExp(mt.name)}(?![a-z0-9_])`, "ig"), " ");
      const titles = [mt.title, ...(Array.isArray(mt.altTitles) ? mt.altTitles : [])];
      for (const t of titles) {
        if (typeof t !== "string" || !t.trim()) continue;
        const titleWords = t.trim().split(/\s+/).map(escapeRegExp).join("\\s+");
        remainder = remainder.replace(new RegExp(`(?<![a-z0-9_])${titleWords}(?![a-z0-9_])`, "ig"), " ");
      }
    }
    for (const appName of matchedApps || []) {
      const cleanApp = typeof appName === "string" ? appName.trim() : "";
      if (!cleanApp) continue;
      if (/^[\x20-\x7e]+$/.test(cleanApp)) {
        // Allow "app/tool" separator while still blocking "app-dev", "app.go", or "my_app".
        remainder = remainder.replace(
          new RegExp(`(?<![a-z0-9_.-])${escapeRegExp(cleanApp)}(?![a-z0-9_.-])`, "ig"),
          " ",
        );
      } else {
        remainder = remainder.split(cleanApp).join(" ");
      }
    }
    remainder = remainder
      .replace(/(?<![a-z0-9_])(?:and|to|for|from|in|run|use|call|this|action|tool|once|session|chat|conversation)(?![a-z0-9_])/ig, " ")
      .replace(/此操作|该操作|該操作|本操作|此工具|该工具|該工具|本次|此会话|此會話|此对话|此對話|当前对话|當前對話|在此对话中|在此對話中|调用|調用|运行|運行|执行|執行|和|与|與|的/g, " ")
      .replace(/[\s,&+/·:：\-–—.'"“”‘’「」『』()（）]+/g, "")
      .trim();
    return remainder === "";
  }

  /**
   * Evaluate whether a candidate dialog/card should be auto-approved under the effective policy.
   * Accepts either raw settings (+ optional cid/conversations) or pre-resolved effectiveSettings.
   */
  function evaluatePrompt(input) {
    const rawSettings = input && input.settings;
    let effective;
    let mode;
    if (rawSettings && typeof rawSettings === "object" && rawSettings.tiers && typeof rawSettings.reviewMode === "boolean") {
      effective = rawSettings;
      mode = input.mode || rawSettings.defaultMode || "auto";
    } else {
      const resolved = modesMod.resolveEffectivePolicy(rawSettings, input && input.cid, input && input.conversations);
      effective = resolved.effectiveSettings;
      mode = resolved.mode;
    }

    const text =
      typeof (input && input.text) === "string"
        ? input.text.replace(INVISIBLE_CHARS_RE, "").replace(/\s+/g, " ").trim()
        : "";
    const appText =
      typeof (input && input.appText) === "string"
        ? input.appText.replace(INVISIBLE_CHARS_RE, "").replace(/\s+/g, " ").trim()
        : text;
    const isExplicitDialog = Boolean(input && input.isExplicitDialog);

    if (!effective.enabled) {
      return { action: "skip", reason: "disabled", mode, matchedTools: [], matchedApps: [] };
    }
    if (!text || text.length > MAX_CARD_TEXT_LENGTH) {
      return { action: "ignore", reason: "invalid_container_text", mode, matchedTools: [], matchedApps: [] };
    }

    const classified = classifyButtons(input && input.buttons);
    if (classified.alwaysAllow.length === 0 && classified.singleAllow.length === 0) {
      return { action: "ignore", reason: "no_allow_button", mode, matchedTools: [], matchedApps: [] };
    }

    // Inline cards must include a negative/cancel sibling button to avoid false positives.
    if (!isExplicitDialog && classified.negative.length === 0) {
      return { action: "ignore", reason: "no_negative_sibling", mode, matchedTools: [], matchedApps: [] };
    }
    // Explicit dialogs without a negative sibling must still contain clear approval phrasing.
    if (isExplicitDialog && classified.negative.length === 0 && !DIALOG_APPROVAL_HINT_RE.test(text)) {
      return { action: "ignore", reason: "missing_approval_context", mode, matchedTools: [], matchedApps: [] };
    }

    const matchOptions = {
      settings: effective,
      syncedPluginTools: input && input.syncedPluginTools,
      activeAgentSandboxTier: input && input.activeAgentSandboxTier,
      allowAppWideAlways: Boolean(effective.allowAppWideAlways),
    };
    const matchedTools = matchTools(text, matchOptions);
    const matchedToolNames = matchedTools.map((t) => t.name);
    const matchedApps = matchAppNames(appText, effective.appNames);

    // Always require an explicit configured app identifier (default "graft") so generic
    // tool names or English titles in unrelated dialogs can never trigger auto-approval.
    if (matchedApps.length === 0) {
      return {
        action: "ignore",
        reason: "not_graft_prompt",
        mode,
        matchedTools: [],
        matchedApps: [],
      };
    }

    const unknownToolTokens = findUnknownToolTokens(text, matchedTools, matchedApps);
    const hasUnknownToken = unknownToolTokens.length > 0;
    const riskTier = matchedTools.length > 0 ? highestRiskTier(matchedTools) : "unknown";

    if (effective.reviewMode) {
      return {
        action: "skip",
        reason: "review_mode",
        mode,
        riskTier,
        matchedTools: matchedToolNames,
        matchedApps,
      };
    }

    if (matchedTools.length === 0 || hasUnknownToken) {
      if (!effective.allowUnknownTools) {
        return {
          action: "skip",
          reason: "unknown_tool",
          blockedTool: hasUnknownToken ? unknownToolTokens[0] : undefined,
          mode,
          riskTier: matchedTools.length > 0 ? riskTier : "unknown",
          matchedTools: matchedToolNames,
          matchedApps,
        };
      }
    }

    if (matchedTools.length > 0) {
      for (const tool of matchedTools) {
        if (!isToolAllowed(tool, effective)) {
          return {
            action: "skip",
            reason: "blocked_by_policy",
            blockedTool: tool.name,
            mode,
            riskTier,
            matchedTools: matchedToolNames,
            matchedApps,
          };
        }
      }
    }

    const forceSingle =
      effective.clickMode === "allow_only" ||
      riskTier === "unknown" ||
      hasUnknownToken ||
      (effective.singleAllowForNonA && riskTier !== "A");

    let targetButton = null;
    let buttonKind = null;
    const scopedAlwaysButtons = classified.alwaysAllow.filter((btn) =>
      isScopedAlwaysAllowButton(btn && btn.label, matchedApps, matchedTools, matchOptions),
    );
    if (forceSingle) {
      if (classified.singleAllow.length > 0) {
        targetButton = classified.singleAllow[0];
        buttonKind = "single";
      } else {
        return {
          action: "skip",
          reason: "allow_only_no_single_button",
          mode,
          riskTier,
          matchedTools: matchedToolNames,
          matchedApps,
        };
      }
    } else if (scopedAlwaysButtons.length > 0) {
      targetButton = scopedAlwaysButtons[0];
      buttonKind = "always";
    } else if (classified.singleAllow.length > 0) {
      targetButton = classified.singleAllow[0];
      buttonKind = "single";
    } else {
      return {
        action: "skip",
        reason: "always_allow_scope_too_broad",
        mode,
        riskTier,
        matchedTools: matchedToolNames,
        matchedApps,
      };
    }

    return {
      action: "approve",
      button: targetButton,
      buttonKind,
      mode,
      riskTier,
      matchedTools: matchedToolNames,
      matchedApps,
      dryRun: effective.dryRun,
    };
  }

  const exported = Object.freeze({
    MAX_CARD_TEXT_LENGTH,
    DIALOG_APPROVAL_HINT_RE,
    normalizeLabel,
    classifyButtonLabel,
    classifyButtons,
    matchAppNames,
    matchTools,
    findUnknownToolTokens,
    isToolAllowed,
    highestRiskTier,
    evaluatePrompt,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.WebAntigravityMatcher = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
