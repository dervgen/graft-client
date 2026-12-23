(function initWebAntigravityI18n(root) {
  "use strict";

  const SUPPORTED_LOCALES = Object.freeze(["zh-CN", "en"]);
  const LANGUAGE_PREFS = Object.freeze(["auto", "zh-CN", "en"]);

  const MESSAGES = Object.freeze({
    "zh-CN": Object.freeze({
      appName: "graft",
      statusOn: "已启用",
      statusDry: "模拟",
      statusOff: "已暂停",
      masterEnable: "启用",
      langToggleTitle: "切换界面语言（中文 / English）",
      langToggleShort: "EN",

      // Tabs
      tabTasks: "会话",
      tabPolicy: "权限",
      tabHistory: "历史",
      tabSettings: "设置",

      // Modes
      modeInherit: "跟随全局",
      modeReview: "审查",
      modeReviewLong: "手动审查 (Review)",
      modeReviewDesc: "所有操作均需人工确认，并关闭后台保活。",
      modeAsk: "询问",
      modeAskLong: "谨慎询问 (Ask)",
      modeAskDesc: "仅自动放行 A 档，且强制点击「允许一次」；B/C 档保留人工确认。",
      modeAuto: "自动",
      modeAutoLong: "自动 (Auto)",
      modeAutoDesc: "自动放行 A 档（优先「始终允许」），B/C 档保留人工确认。",
      modeTurbo: "全速",
      modeTurboLong: "全速 (Turbo：A + B + C)",
      modeTurboDesc: "自动放行 A + B + C 档并启用标签组与保活；可通过档位/单工具覆写手动关闭。",

      // Tasks tab
      currentConvHeading: "当前活动对话",
      noActiveGeminiTab: "未检测到 Gemini 对话标签页",
      noActiveGeminiHint: "打开 https://gemini.google.com/app/... 后可在此按对话切换权限模式。",
      convUntitled: "未命名对话",
      convAttachReady: "脚本已就绪",
      convAttachMissing: "请刷新此 Gemini 标签页以挂载脚本",
      convModeLabel: "此对话模式",
      convScopeGlobal: "跟随全局",
      convScopeOverride: "独立设置",
      convResetGlobalBtn: "恢复全局",
      convModeResetGlobal: "对话 {cid} 已恢复跟随全局（{mode}）",
      watchToggle: "加入监控组",
      watchedBadge: "监控中",
      openTabBtn: "聚焦",
      groupNowBtn: "归组",
      unwatchBtn: "移除",
      watchedListHeading: "监控与已记录对话 ({count})",
      watchedListEmpty: "暂无已记录对话。在 Gemini 打开对话或手动添加后会自动显示在这里。",
      manualAddSummary: "按 URL 或对话 ID 添加",
      manualInputPlaceholder: "粘贴 gemini.google.com/app/... 或对话 ID",
      manualModeSelectLabel: "初始模式",
      manualAddBtn: "添加",
      manualAddInvalid: "请输入有效的 Gemini 对话 URL 或 ID",
      manualAddOk: "已添加对话 {cid}",
      convModeSaved: "对话 {cid} 已切换为「{mode}」",
      convRemoved: "已移除对话 {cid}",
      tabGroupedOk: "已归入标签组「{title}」",
      tabGroupFailed: "归组失败：{error}",
      tabOpenedOk: "已切换至对话 {cid}",

      // Policy tab
      globalModeHeading: "全局默认模式",
      clickPolicyHeading: "点击与匹配策略",
      clickModeLabel: "默认点击按钮",
      clickModePreferAlways: "优先「始终允许」，否则「允许」",
      clickModeAllowOnly: "仅点击「允许」（不持久化）",
      singleNonALabel: "B/C 档仅点「允许一次」，不点「始终允许」",
      dryRunLabel: "Dry-Run 模拟模式（只记录日志，不实际点击）",
      allowUnknownLabel: "未识别具体工具名时仍通过（仅限匹配应用名）",
      delayLabel: "点击延迟 (ms)",
      appNamesLabel: "应用标识（逗号分隔）",
      tiersHeading: "权限分档（{count} 个工具）",
      toolFilterPlaceholder: "筛选工具名或说明…",
      tierALabel: "A 档：只读与本地隔离执行",
      tierADesc: "13 个只读工具 + 9 个本地隔离写 / bwrap 沙箱执行工具。",
      tierBLabel: "B 档：远端受控执行与外部协作",
      tierBDesc: "特性分支 PR、PR 评论、白名单 SSH / Colab 执行与释放租约。",
      tierCLabel: "C 档：不可逆合入与计费申请",
      tierCDesc: "合并 PR 与申请计费 Colab VM（含高价 GPU），Turbo 下默认放行，其他模式默认拦截。",
      tierStatusAuto: "自动",
      tierStatusManual: "手动",
      tierOverrideTag: "覆写",
      tierExpand: "展开单工具开关",
      tierExpandOverride: "单工具开关（{count} 项已覆写）",
      tierToggled: "{tier} 档已设为{state}",
      toolToggled: "{tool} 已设为{state}",
      stateAuto: "自动",
      stateManual: "手动",
      policyUpdated: "策略已更新",
      modeDefaultSaved: "全局默认模式已切换为「{mode}」",
      dryRunEnabled: "已开启 Dry-Run 模拟模式",
      dryRunDisabled: "已关闭 Dry-Run，恢复实际点击",
      delaySaved: "已设置点击延迟 {ms} ms",
      appNamesSaved: "应用标识已更新：{names}",
      enabledToast: "已开启自动确认",
      disabledToast: "已暂停自动确认",
      noToolsMatchFilter: "没有匹配的工具",

      // History tab
      statApproved: "已放行",
      statAlways: "始终允许",
      statSingle: "允许一次",
      statSkipped: "已跳过",
      dryRunStat: "模拟 {count}",
      historyHeading: "审批时间线（最多 {max} 条）",
      filterScopeAll: "全部对话",
      filterScopeCurrent: "仅当前对话",
      filterActionAll: "全部动作",
      filterActionApprove: "已放行",
      filterActionSkip: "已跳过",
      filterActionDryRun: "模拟命中",
      filterTierAll: "全部档位",
      filterTierA: "A 档",
      filterTierB: "B 档",
      filterTierC: "C 档",
      filterTierUnknown: "未知",
      filterScopeLabel: "对话范围筛选",
      filterActionLabel: "动作筛选",
      filterTierLabel: "档位筛选",
      navPanelsLabel: "侧边栏标签页",
      tierOverrideHint: "全局档位覆写会影响所有非 Review 模式",
      historyEmpty: "暂无命中记录。在 gemini.google.com 触发 graft 确认弹窗后会自动记录。",
      actionApproveAlways: "始终允许",
      actionApproveSingle: "允许一次",
      actionDryAlways: "模拟 · 始终允许",
      actionDrySingle: "模拟 · 允许一次",
      actionSkip: "已跳过",
      unknownToolName: "未知工具",
      buttonPrefix: "按钮：{label}",
      btnRescan: "立即重扫",
      btnDiag: "复制诊断",
      btnClear: "清空日志",
      btnClearConfirm: "确认清空？",
      rescanOk: "已重扫：候选容器 {scanned}，命中 {matched}",
      rescanNoTab: "当前标签页未响应（请确认在 gemini.google.com 并刷新）",
      diagCopied: "已复制脱敏诊断快照到剪贴板",
      diagFailed: "剪贴板写入失败",
      clearedOk: "已清空统计与审批历史",
      clearFailed: "清空失败：{error}",

      // Reasons
      reason_disabled: "插件已暂停",
      reason_review_mode: "当前对话处于手动审查 (Review) 模式",
      reason_unknown_tool: "未识别具体工具名",
      reason_blocked_by_policy: "被模式/档位或单工具规则拦截",
      reason_allow_only_no_single_button: "策略要求仅单次允许，但弹窗仅有始终允许",
      reason_always_allow_scope_too_broad: "始终允许按钮作用域过宽，已安全跳过",
      reason_dry_run: "Dry-Run 模拟命中",
      reason_skipped: "已跳过",

      // Settings tab
      settingsLangHeading: "界面语言",
      langPrefLabel: "显示语言",
      langAuto: "跟随浏览器",
      langZh: "简体中文",
      langEn: "English",
      settingsRuntimeHeading: "后台保活与标签组",
      keepaliveLabel: "后台标签页防节流保活",
      keepaliveHint: "仅在非 Review 且启用时通过受控可见性/rAF/Web Lock 减少后台冻结（零 RPC 拦截）。",
      autoTabGroupLabel: "监控与 Turbo 对话自动归入标签组",
      tabGroupTitleLabel: "标签组名称",
      preventDiscardLabel: "防止内存节省模式自动休眠监控标签页",
      settingsDangerHeading: "数据与隐私",
      privacyNote: "100% 本地运行：仅请求 gemini.google.com 主机权限，零外部联网、零 RPC 拦截、零遥测上报。",
      btnReset: "恢复默认设置",
      btnResetConfirm: "确认恢复默认？",
      resetOk: "已恢复默认设置（全局 Auto，仅 A 档自动，B/C 保留人工确认）",
      saveFailed: "保存失败：{error}",
      loadFailed: "读取配置失败：{error}",
      langSaved: "界面语言已切换",
      settingsSaved: "设置已保存",
    }),
    en: Object.freeze({
      appName: "graft",
      statusOn: "Active",
      statusDry: "Dry-Run",
      statusOff: "Paused",
      masterEnable: "Enable",
      langToggleTitle: "Switch UI language (中文 / English)",
      langToggleShort: "中文",

      // Tabs
      tabTasks: "Tasks",
      tabPolicy: "Policy",
      tabHistory: "History",
      tabSettings: "Settings",

      // Modes
      modeInherit: "Global",
      modeReview: "Review",
      modeReviewLong: "Request Review",
      modeReviewDesc: "Require manual approval for every action and disable keepalive.",
      modeAsk: "Ask",
      modeAskLong: "Ask (Single Allow)",
      modeAskDesc: "Auto-approve Tier A using single Allow only; keep B/C manual.",
      modeAuto: "Auto",
      modeAutoLong: "Auto (Default)",
      modeAutoDesc: "Auto-approve Tier A (prefer Always allow); keep B/C manual.",
      modeTurbo: "Turbo",
      modeTurboLong: "Turbo (A + B + C)",
      modeTurboDesc: "Auto-approve A + B + C with tab group & keepalive; override per tier or tool if needed.",

      // Tasks tab
      currentConvHeading: "Active Conversation",
      noActiveGeminiTab: "No active Gemini conversation tab",
      noActiveGeminiHint: "Open https://gemini.google.com/app/... to set per-conversation modes.",
      convUntitled: "Untitled Conversation",
      convAttachReady: "Script attached",
      convAttachMissing: "Refresh this Gemini tab to attach script",
      convModeLabel: "Mode for this conversation",
      convScopeGlobal: "Global default",
      convScopeOverride: "Override",
      convResetGlobalBtn: "Use global",
      convModeResetGlobal: "Conversation {cid} reset to global ({mode})",
      watchToggle: "Watch in tab group",
      watchedBadge: "Watching",
      openTabBtn: "Focus",
      groupNowBtn: "Group",
      unwatchBtn: "Remove",
      watchedListHeading: "Watched & Tracked ({count})",
      watchedListEmpty: "No tracked conversations yet. Open one in Gemini or add it below.",
      manualAddSummary: "Add by URL or Conversation ID",
      manualInputPlaceholder: "Paste gemini.google.com/app/... or ID",
      manualModeSelectLabel: "Initial mode",
      manualAddBtn: "Add",
      manualAddInvalid: "Enter a valid Gemini conversation URL or ID",
      manualAddOk: "Added conversation {cid}",
      convModeSaved: "Conversation {cid} set to {mode}",
      convRemoved: "Removed conversation {cid}",
      tabGroupedOk: "Grouped into \"{title}\"",
      tabGroupFailed: "Grouping failed: {error}",
      tabOpenedOk: "Focused conversation {cid}",

      // Policy tab
      globalModeHeading: "Global Default Mode",
      clickPolicyHeading: "Click & Matching Policy",
      clickModeLabel: "Default button action",
      clickModePreferAlways: "Prefer 'Always allow', else 'Allow'",
      clickModeAllowOnly: "Click 'Allow' once only (no persist)",
      singleNonALabel: "Use single 'Allow' for Tier B/C (never Always allow)",
      dryRunLabel: "Dry-Run mode (log matches without clicking)",
      allowUnknownLabel: "Approve unknown tool names when app matches",
      delayLabel: "Click delay (ms)",
      appNamesLabel: "App identifiers (comma-separated)",
      tiersHeading: "Permission Tiers ({count} tools)",
      toolFilterPlaceholder: "Filter tool name or description…",
      tierALabel: "Tier A: Read-only & Isolated Local",
      tierADesc: "13 read-only tools + 9 isolated write / bwrap sandbox tools.",
      tierBLabel: "Tier B: Controlled Remote & External",
      tierBDesc: "Feature-branch PRs, PR comments, allowlisted SSH / Colab exec & release.",
      tierCLabel: "Tier C: Irreversible Merge & Paid Compute",
      tierCDesc: "Merge PR and allocate paid Colab VM (incl. GPUs); auto-approved in Turbo, manual otherwise.",
      tierStatusAuto: "Auto",
      tierStatusManual: "Manual",
      tierOverrideTag: "Override",
      tierExpand: "Show individual tools",
      tierExpandOverride: "Individual tools ({count} overridden)",
      tierToggled: "Tier {tier} set to {state}",
      toolToggled: "{tool} set to {state}",
      stateAuto: "Auto",
      stateManual: "Manual",
      policyUpdated: "Policy updated",
      modeDefaultSaved: "Global default mode set to {mode}",
      dryRunEnabled: "Dry-Run mode enabled",
      dryRunDisabled: "Dry-Run disabled; live clicking restored",
      delaySaved: "Click delay set to {ms} ms",
      appNamesSaved: "App identifiers updated: {names}",
      enabledToast: "Auto-approval enabled",
      disabledToast: "Auto-approval paused",
      noToolsMatchFilter: "No matching tools",

      // History tab
      statApproved: "Approved",
      statAlways: "Always",
      statSingle: "Single",
      statSkipped: "Skipped",
      dryRunStat: "Dry-Run {count}",
      historyHeading: "Approval Timeline (max {max})",
      filterScopeAll: "All chats",
      filterScopeCurrent: "Active chat",
      filterActionAll: "All actions",
      filterActionApprove: "Approved",
      filterActionSkip: "Skipped",
      filterActionDryRun: "Dry-Run",
      filterTierAll: "All tiers",
      filterTierA: "Tier A",
      filterTierB: "Tier B",
      filterTierC: "Tier C",
      filterTierUnknown: "Unknown",
      filterScopeLabel: "Filter by conversation",
      filterActionLabel: "Filter by action",
      filterTierLabel: "Filter by tier",
      navPanelsLabel: "Side panel tabs",
      tierOverrideHint: "Global tier override applies to all non-Review modes",
      historyEmpty: "No events yet. Trigger a graft confirmation prompt on gemini.google.com to populate history.",
      actionApproveAlways: "Always allow",
      actionApproveSingle: "Allow once",
      actionDryAlways: "Dry-Run · Always",
      actionDrySingle: "Dry-Run · Single",
      actionSkip: "Skipped",
      unknownToolName: "unknown tool",
      buttonPrefix: "Button: {label}",
      btnRescan: "Rescan now",
      btnDiag: "Copy diagnostics",
      btnClear: "Clear history",
      btnClearConfirm: "Confirm clear?",
      rescanOk: "Rescanned: {scanned} candidates, {matched} matched",
      rescanNoTab: "Active tab did not respond (open gemini.google.com and refresh)",
      diagCopied: "Copied sanitized diagnostics snapshot",
      diagFailed: "Failed to write to clipboard",
      clearedOk: "Cleared stats and history",
      clearFailed: "Clear failed: {error}",

      // Reasons
      reason_disabled: "Extension paused",
      reason_review_mode: "Conversation is in Request Review mode",
      reason_unknown_tool: "Unknown tool name",
      reason_blocked_by_policy: "Blocked by mode, tier, or tool override",
      reason_allow_only_no_single_button: "Single-allow policy requires a single Allow button",
      reason_always_allow_scope_too_broad: "Always-allow scope too broad; skipped safely",
      reason_dry_run: "Dry-Run match",
      reason_skipped: "Skipped",

      // Settings tab
      settingsLangHeading: "Language",
      langPrefLabel: "Display language",
      langAuto: "Follow browser",
      langZh: "简体中文",
      langEn: "English",
      settingsRuntimeHeading: "Background Keepalive & Tab Groups",
      keepaliveLabel: "Background tab anti-throttle keepalive",
      keepaliveHint: "Uses scoped visibility/rAF/Web Lock only when active and not in Review (zero RPC hooks).",
      autoTabGroupLabel: "Auto-group watched & Turbo conversations",
      tabGroupTitleLabel: "Tab group title",
      preventDiscardLabel: "Prevent Memory Saver from discarding watched tabs",
      settingsDangerHeading: "Data & Privacy",
      privacyNote: "100% local: scoped to gemini.google.com only, zero external network calls, zero RPC interception, zero telemetry.",
      btnReset: "Reset defaults",
      btnResetConfirm: "Confirm reset?",
      resetOk: "Defaults restored (global Auto: Tier A auto, B/C manual)",
      saveFailed: "Save failed: {error}",
      loadFailed: "Load failed: {error}",
      langSaved: "Display language updated",
      settingsSaved: "Settings saved",
    }),
  });

  function resolveLocale(pref, browserLang) {
    if (pref === "zh-CN" || pref === "en") return pref;
    let raw = browserLang;
    if (!raw && root.chrome && root.chrome.i18n && typeof root.chrome.i18n.getUILanguage === "function") {
      try {
        raw = root.chrome.i18n.getUILanguage();
      } catch (_err) {
        raw = "";
      }
    }
    if (!raw && root.navigator && typeof root.navigator.language === "string") {
      raw = root.navigator.language;
    }
    return /^zh\b/i.test(String(raw || "")) ? "zh-CN" : "en";
  }

  function t(locale, key, params) {
    const dict = MESSAGES[locale] || MESSAGES.en;
    const fallback = MESSAGES.en;
    let str = Object.prototype.hasOwnProperty.call(dict, key)
      ? dict[key]
      : Object.prototype.hasOwnProperty.call(fallback, key)
        ? fallback[key]
        : key;
    if (params && typeof params === "object") {
      for (const [k, v] of Object.entries(params)) {
        str = str.split(`{${k}}`).join(String(v));
      }
    }
    return str;
  }

  function toolSummary(locale, tool) {
    if (!tool) return "";
    return locale === "zh-CN" ? tool.summaryZh || tool.summaryEn || "" : tool.summaryEn || tool.summaryZh || "";
  }

  const exported = Object.freeze({
    SUPPORTED_LOCALES,
    LANGUAGE_PREFS,
    MESSAGES,
    resolveLocale,
    t,
    toolSummary,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.WebAntigravityI18n = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
