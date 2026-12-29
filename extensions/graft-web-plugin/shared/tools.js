(function initWebAntigravityTools(root) {
  "use strict";

  // Canonical 54 agent MCP tools mirrored from graft-common/toolspec/catalog.go & protocol/tools.json.
  // Tiers reflect local sandbox blast radius:
  //   A (33): read-only inspection & isolated/local workspace operations
  //   B (18): destructive workdir/sandbox cleanup, deps/custom commands, local actions, remote tasks & external ops
  //   C  (3): package publish, irreversible merges & paid GPU VM allocation
  const AGENT_TOOLS = Object.freeze([
    // Tier A — Read-only & local/isolated (33)
    Object.freeze({ name: "list_workspaces", title: "List Workspaces", tier: "A", scope: "agent", summaryZh: "列出基线/当前会话工作区（或 all=true 全量活跃 worktree）、能力与只读沙箱状态", summaryEn: "List baseline/current-session (or all=true active) worktrees, capabilities, and read-only sandbox status" }),
    Object.freeze({ name: "fork_workspace", title: "Fork Workspace", tier: "A", scope: "agent", summaryZh: "派生隔离会话工作区", summaryEn: "Fork isolated session workspace" }),
    Object.freeze({ name: "create_workdir", title: "Create Workdir", tier: "A", scope: "agent", summaryZh: "创建多仓隔离工作目录", summaryEn: "Create isolated multi-repo session workdir" }),
    Object.freeze({ name: "workspace_context", title: "Workspace Context", tier: "A", scope: "agent", summaryZh: "读取规则、技能、工具链与配方", summaryEn: "Read rules, skills, toolchains, and recipes" }),
    Object.freeze({ name: "list_files", title: "List Files", tier: "A", scope: "agent", summaryZh: "列出目录文件", summaryEn: "List files in directory" }),
    Object.freeze({ name: "read_file", title: "Read File", tier: "A", scope: "agent", summaryZh: "读取文件或图片", summaryEn: "Read text file or image" }),
    Object.freeze({ name: "search_text", title: "Search Text", tier: "A", scope: "agent", summaryZh: "搜索代码与文档", summaryEn: "Search code and documentation" }),
    Object.freeze({ name: "inspect_file", title: "Inspect File", tier: "A", scope: "agent", summaryZh: "纯 Go 文件元数据/哈希/行数/结构化查询", summaryEn: "Pure-Go file metadata, hash, wc, diff, and JSON/YAML query" }),
    Object.freeze({ name: "git_inspect", title: "Inspect Git", tier: "A", scope: "agent", summaryZh: "只读查看 Git 状态、Diff、分支与 Stash", summaryEn: "Inspect Git status, diffs, branches, and stashes" }),
    Object.freeze({ name: "edit_file", title: "Edit File", tier: "A", scope: "agent", summaryZh: "编辑隔离工作区文件", summaryEn: "Edit files in isolated workspace" }),
    Object.freeze({ name: "workspace_notes", title: "Workspace Notes", tier: "A", scope: "agent", summaryZh: "批量持久化工作区外挂便签与发现", summaryEn: "Batch-persist workspace notes and findings" }),
    Object.freeze({ name: "run_tests", title: "Run Tests", tier: "A", scope: "agent", summaryZh: "运行分类受限的测试套件", summaryEn: "Run categorized test suites in sandbox" }),
    Object.freeze({ name: "run_check", title: "Run Checks", tier: "A", scope: "agent", summaryZh: "只读运行 Lint/类型/Vet/安全检查", summaryEn: "Run read-only lint, typecheck, vet, and security checks" }),
    Object.freeze({ name: "format_code", title: "Format Code", tier: "A", scope: "agent", summaryZh: "按白名单格式化代码", summaryEn: "Format source files with allowlisted formatter" }),
    Object.freeze({ name: "build_project", title: "Build Project", tier: "A", scope: "agent", summaryZh: "在隔离沙箱中编译构建项目", summaryEn: "Build project targets in sandbox" }),
    Object.freeze({ name: "run_recipe", title: "Run Project Recipe", tier: "A", scope: "agent", summaryZh: "执行已探测的 just/make/package.json 配方", summaryEn: "Execute declared just/make/task/package.json recipe" }),
    Object.freeze({ name: "task_status", title: "Poll Task Status", tier: "A", scope: "agent", summaryZh: "只读轮询异步任务状态与日志", summaryEn: "Poll async task status and logs" }),
    Object.freeze({ name: "task_cancel", title: "Cancel Background Task", tier: "A", scope: "agent", summaryZh: "终止本地或远端异步任务", summaryEn: "Cancel local or remote background task" }),
    Object.freeze({ name: "github_list_repos", title: "List GitHub Repos", tier: "A", scope: "agent", summaryZh: "列出可访问 GitHub 仓库", summaryEn: "List accessible GitHub repositories" }),
    Object.freeze({ name: "github_clone", title: "Clone GitHub Repo", tier: "A", scope: "agent", summaryZh: "克隆仓库到隔离工作区", summaryEn: "Clone repo into isolated workspace" }),
    Object.freeze({ name: "github_pr_status", title: "GitHub PR Status", tier: "A", scope: "agent", summaryZh: "查询 PR 状态与 CI", summaryEn: "Query PR status and checks" }),
    Object.freeze({ name: "github_issue", title: "Inspect GitHub Issues", tier: "A", scope: "agent", summaryZh: "查看 Issue 与评论", summaryEn: "Inspect GitHub issues and comments" }),
    Object.freeze({ name: "github_rebase", title: "Rebase Workspace Branch", tier: "A", scope: "agent", summaryZh: "在隔离分支执行 rebase", summaryEn: "Rebase isolated workspace branch" }),
    Object.freeze({ name: "github_actions", title: "GitHub Actions & CI Workflows", tier: "A", scope: "agent", summaryZh: "查看或管理 Actions 工作流与日志", summaryEn: "Inspect or control GitHub Actions workflows and logs" }),
    Object.freeze({ name: "github_search", title: "Search GitHub Issues, PRs & Code", tier: "A", scope: "agent", summaryZh: "搜索 GitHub Issue、PR 与代码", summaryEn: "Search GitHub issues, PRs, and code" }),
    Object.freeze({ name: "init_workspace_env", title: "Initialize Workspace Dev Env", tier: "A", scope: "agent", summaryZh: "绑定共享缓存与锁文件预热", summaryEn: "Attach shared caches and prewarm lockfiles" }),
    Object.freeze({ name: "dev_env", title: "Manage Dev Environment, Toolchains & Mirrors", tier: "A", scope: "agent", summaryZh: "诊断工具链、镜像/代理并管理受控安装", summaryEn: "Inspect toolchains, mirrors/proxies, and curated installs" }),
    Object.freeze({ name: "ssh_list_targets", title: "List SSH Targets", tier: "A", scope: "agent", summaryZh: "列出 SSH 靶机摘要", summaryEn: "List allowlisted SSH targets" }),
    Object.freeze({ name: "colab_list", title: "List Colab Accounts & Leases", tier: "A", scope: "agent", summaryZh: "列出 Colab 账号与租约", summaryEn: "List Colab accounts and active leases" }),
    Object.freeze({ name: "fleet_manage", title: "Manage Repo Fleets", tier: "A", scope: "agent", summaryZh: "管理 Fleet 与基线同步", summaryEn: "Manage repo fleets and baseline sync" }),
    Object.freeze({ name: "fleet_inspect", title: "Inspect Repo Fleet", tier: "A", scope: "agent", summaryZh: "跨仓只读总览、搜索与审查账本查询", summaryEn: "Read-only cross-repo overview, search, and review ledger inspection" }),
    Object.freeze({ name: "review_ledger", title: "Cross-Repo Review Ledger", tier: "A", scope: "agent", summaryZh: "批量落盘跨仓审查账本与仓库进度", summaryEn: "Batch-record cross-repo review ledger findings and repo status" }),
    Object.freeze({ name: "list_actions", title: "List Actions", tier: "A", scope: "agent", summaryZh: "列出本机扩展与仓库 Playbook 动作", summaryEn: "List local extensions and repo playbook actions" }),

    // Tier B — Destructive cleanup, deps/custom scripts, local actions, remote execution & external ops (18)
    Object.freeze({ name: "add_worktree", title: "Add Worktree", tier: "B", scope: "agent", summaryZh: "向工作目录挂载可写 worktree", summaryEn: "Attach writable worktree to workdir" }),
    Object.freeze({ name: "remove_worktree", title: "Remove Worktree", tier: "B", scope: "agent", summaryZh: "移除工作目录内的可写 worktree", summaryEn: "Remove writable worktree from workdir" }),
    Object.freeze({ name: "delete_workdir", title: "Delete Workdir", tier: "B", scope: "agent", summaryZh: "删除整个工作目录及挂载 worktree", summaryEn: "Delete entire workdir and attached worktrees" }),
    Object.freeze({ name: "prune_workdirs", title: "Prune Workdirs", tier: "B", scope: "agent", summaryZh: "清理过期或已合入工作目录", summaryEn: "Prune expired or merged workdirs" }),
    Object.freeze({ name: "sandbox_manage", title: "Manage Sandbox & Workspaces", tier: "B", scope: "agent", summaryZh: "维护沙箱工作区（列出/清理/限制/置顶/GC）", summaryEn: "Maintain sandbox workspaces (list, cleanup, limits, pin, GC)" }),
    Object.freeze({ name: "git_manage", title: "Manage Local Git", tier: "B", scope: "agent", summaryZh: "执行受护栏约束的本地 Git 操作", summaryEn: "Run guarded host local Git operations" }),
    Object.freeze({ name: "manage_deps", title: "Manage Dependencies", tier: "B", scope: "agent", summaryZh: "锁文件依赖检查与安全同步", summaryEn: "Verify or safely sync locked dependencies" }),
    Object.freeze({ name: "run_custom", title: "Run Custom Command", tier: "B", scope: "agent", summaryZh: "执行 agent.json 预注册具名命令", summaryEn: "Run pre-registered custom_commands alias" }),
    Object.freeze({ name: "run_action", title: "Run Local Action", tier: "B", scope: "agent", summaryZh: "执行已签收的本机扩展或仓库 Playbook 动作", summaryEn: "Run a trusted local extension or repo playbook action" }),
    Object.freeze({ name: "github_submit_pr", title: "Submit GitHub PR", tier: "B", scope: "agent", summaryZh: "推送特性分支并创建/更新 PR", summaryEn: "Push feature branch and create/update PR" }),
    Object.freeze({ name: "github_pr_comment", title: "Comment on GitHub PR", tier: "B", scope: "agent", summaryZh: "发表或回复 PR 评论", summaryEn: "Post or reply to PR comments" }),
    Object.freeze({ name: "github_issue_manage", title: "Manage GitHub Issues", tier: "B", scope: "agent", summaryZh: "创建、编辑、评论或开关 Issue", summaryEn: "Create, edit, comment, close, or reopen issues" }),
    Object.freeze({ name: "github_pr_manage", title: "Manage GitHub Pull Request", tier: "B", scope: "agent", summaryZh: "编辑 PR 元数据、审阅人或草稿状态", summaryEn: "Manage PR metadata, reviewers, draft state, and updates" }),
    Object.freeze({ name: "github_pr_review", title: "Review GitHub Pull Request", tier: "B", scope: "agent", summaryZh: "提交 PR 审查、行级评论与解决讨论", summaryEn: "Submit PR reviews, inline comments, and resolve threads" }),
    Object.freeze({ name: "github_release", title: "Manage GitHub Releases", tier: "B", scope: "agent", summaryZh: "管理 GitHub Release 草稿与资产", summaryEn: "Manage GitHub release drafts and assets" }),
    Object.freeze({ name: "ssh_run_task", title: "Run Task via SSH Target", tier: "B", scope: "agent", summaryZh: "在白名单 SSH 靶机执行分类任务", summaryEn: "Run categorized task on allowlisted SSH target" }),
    Object.freeze({ name: "colab_run_task", title: "Run Task on Colab Lease", tier: "B", scope: "agent", summaryZh: "在已租用 Colab VM 执行分类任务", summaryEn: "Run categorized task on leased Colab VM" }),
    Object.freeze({ name: "colab_release", title: "Release Colab Lease", tier: "B", scope: "agent", summaryZh: "停止并释放 Colab VM", summaryEn: "Stop and release Colab VM lease" }),

    // Tier C — Package publish, irreversible merges & paid compute allocation (3)
    Object.freeze({ name: "package_publish", title: "Publish Package / Registry Release", tier: "C", scope: "agent", summaryZh: "预检、演练或发布软件制品包", summaryEn: "Preflight, dry-run, or publish versioned packages" }),
    Object.freeze({ name: "github_merge_pr", title: "Merge GitHub PR", tier: "C", scope: "agent", summaryZh: "不可逆合入目标分支", summaryEn: "Irreversibly merge PR into target branch" }),
    Object.freeze({ name: "colab_apply", title: "Apply Colab Runtime Lease", tier: "C", scope: "agent", summaryZh: "申请计费 Colab VM（含高价 GPU）", summaryEn: "Allocate billed Colab VM (incl. GPUs)" }),
  ]);

  // Control-plane routing, session, diagnostics, mode, and plugin lifecycle tools (7).
  const CONNECTOR_TOOLS = Object.freeze([
    Object.freeze({ name: "list_agents", title: "List Agents", tier: "A", scope: "connector", summaryZh: "列出名下开发机与状态/标签", summaryEn: "List connected graft-agent machines, labels, and status" }),
    Object.freeze({ name: "select_agent", title: "Select Agent", tier: "A", scope: "connector", summaryZh: "绑定或切换当前会话目标开发机", summaryEn: "Bind or switch the active graft-agent for this session" }),
    Object.freeze({ name: "list_sessions", title: "List MCP Sessions", tier: "A", scope: "connector", summaryZh: "查看活跃/空闲 MCP 会话与配额", summaryEn: "List active and idle MCP sessions with quota usage" }),
    Object.freeze({ name: "get_agent_diagnostics", title: "Get Agent Diagnostics", tier: "A", scope: "connector", summaryZh: "获取开发机健康状态与事故时间线", summaryEn: "Inspect agent health, dependencies, and incident timeline" }),
    Object.freeze({ name: "close_session", title: "Close MCP Session", tier: "B", scope: "connector", summaryZh: "关闭一个或多个 MCP 会话释放配额", summaryEn: "Close one or more MCP sessions to free quota" }),
    Object.freeze({ name: "agent_mode", title: "Manage Approval Mode & Grants", tier: "B", scope: "connector", summaryZh: "查看、收紧或申请限时权限模式授权", summaryEn: "Inspect, tighten, revoke, or request timed mode grants" }),
    Object.freeze({ name: "plugin_manage", title: "Manage Agent Plugins (/mcp/v1)", tier: "B", scope: "connector", summaryZh: "查询、安装或启停精选 MCP 插件", summaryEn: "Browse, install, enable, or disable curated agent plugins" }),
  ]);

  // RFC-0017 Remote Agent Configuration tools (13).
  const CONFIG_TOOLS = Object.freeze([
    Object.freeze({ name: "agent_config_get", title: "Get Agent Config", tier: "A", scope: "config", summaryZh: "只读查看脱敏开发机配置与修订", summaryEn: "Read redacted graft-agent configuration and revisions" }),
    Object.freeze({ name: "agent_config_plan", title: "Plan Agent Config Change", tier: "A", scope: "config", summaryZh: "演练校验配置合并补丁与风险分级", summaryEn: "Dry-run validate a config merge patch and risk tiers" }),
    Object.freeze({ name: "agent_config_apply", title: "Apply Agent Config", altTitles: Object.freeze(["Inspect Config Proposals"]), tier: "B", scope: "config", summaryZh: "应用配置补丁或查看审批提案", summaryEn: "Apply validated config patches or inspect proposals" }),
    Object.freeze({ name: "agent_config_set_preset", title: "Update Agent Setting", altTitles: Object.freeze(["Inspect Agent Setting"]), tier: "B", scope: "config", summaryZh: "预览或应用命名开发机配置预设", summaryEn: "Preview or apply named agent configuration presets" }),
    Object.freeze({ name: "agent_config_set_limits", title: "Update Agent Setting", altTitles: Object.freeze(["Inspect Agent Setting"]), tier: "B", scope: "config", summaryZh: "调整模式、并发、资源限额与日志设置", summaryEn: "Update agent mode, concurrency, resource, and log limits" }),
    Object.freeze({ name: "agent_config_toggle_capabilities", title: "Update Agent Setting", altTitles: Object.freeze(["Inspect Agent Setting"]), tier: "B", scope: "config", summaryZh: "开关开发机功能能力标志", summaryEn: "Toggle typed graft-agent capability flags" }),
    Object.freeze({ name: "agent_config_profiles", title: "Update Agent Setting", altTitles: Object.freeze(["Inspect Agent Setting"]), tier: "B", scope: "config", summaryZh: "查看或增量更新命令 Profile 与白名单", summaryEn: "List or update command profiles and custom commands" }),
    Object.freeze({ name: "agent_config_permission_rule", title: "Update Agent Setting", altTitles: Object.freeze(["Inspect Agent Setting"]), tier: "B", scope: "config", summaryZh: "管理有序权限规则列表", summaryEn: "List, append, or remove ordered permission rules" }),
    Object.freeze({ name: "agent_git_account", title: "Manage GitHub & GitLab Accounts", altTitles: Object.freeze(["List Git Accounts"]), tier: "B", scope: "config", summaryZh: "查看或管理 GitHub/GitLab 账号凭据", summaryEn: "List or manage GitHub and GitLab accounts on agent" }),
    Object.freeze({ name: "agent_permission_policy", title: "Manage Permission Policy", altTitles: Object.freeze(["Inspect Permission Policy"]), tier: "B", scope: "config", summaryZh: "查看或更新云端与本地权限策略", summaryEn: "Inspect or update cloud policy and local rules" }),
    Object.freeze({ name: "agent_plugin_manage", title: "Manage Agent Plugins", altTitles: Object.freeze(["List Agent Plugins"]), tier: "B", scope: "config", summaryZh: "查看或提交开发机插件配置补丁", summaryEn: "Inspect or submit agent plugin configuration patches" }),
    Object.freeze({ name: "agent_runner_manage", title: "Manage Remote Runners", tier: "B", scope: "config", summaryZh: "登记或轮换 SSH/Colab 远端凭据", summaryEn: "Enroll or rotate encrypted SSH or Colab runner credentials" }),
    Object.freeze({ name: "agent_control", title: "Agent Control", altTitles: Object.freeze(["Agent Status"]), tier: "B", scope: "config", summaryZh: "查看状态或执行暂停/恢复/重载控制", summaryEn: "Inspect agent status or trigger pause, resume, or reload" }),
  ]);

  // Deprecated legacy aliases retained strictly for safety guarding during v1.15 -> v2.0 transition (3).
  const LEGACY_TOOLS = Object.freeze([
    Object.freeze({ name: "run_command", title: "Run Command", tier: "B", scope: "legacy", summaryZh: "已弃用遗留命令执行别名", summaryEn: "Deprecated legacy command execution alias" }),
    Object.freeze({ name: "ssh_exec", title: "Run SSH Command", tier: "B", scope: "legacy", summaryZh: "已弃用遗留 SSH 执行别名", summaryEn: "Deprecated legacy SSH execution alias" }),
    Object.freeze({ name: "colab_exec", title: "Run Colab Command", tier: "B", scope: "legacy", summaryZh: "已弃用遗留 Colab 执行别名", summaryEn: "Deprecated legacy Colab execution alias" }),
  ]);

  // Active 74 static tools surfaced in Side Panel Policy tab (54 agent + 7 connector + 13 config).
  const TOOLS = Object.freeze([...AGENT_TOOLS, ...CONNECTOR_TOOLS, ...CONFIG_TOOLS]);
  const ALL_STATIC_TOOLS = Object.freeze([...TOOLS, ...LEGACY_TOOLS]);

  const TOOLS_BY_NAME = Object.freeze(
    TOOLS.reduce((acc, tool) => {
      acc[tool.name] = tool;
      return acc;
    }, Object.create(null)),
  );

  const ALL_STATIC_TOOLS_BY_NAME = Object.freeze(
    ALL_STATIC_TOOLS.reduce((acc, tool) => {
      acc[tool.name] = tool;
      return acc;
    }, Object.create(null)),
  );

  const SANDBOX_EXEC_TOOLS = new Set([
    "run_command",
    "run_tests",
    "run_check",
    "format_code",
    "build_project",
    "run_recipe",
    "manage_deps",
    "run_custom",
  ]);

  const SANDBOX_RUN_CMD_TIER = Object.freeze({
    linux_bwrap: "A",
    windows_wsl2_bwrap: "A",
    macos_seatbelt: "B",
    windows_appcontainer_job: "B",
    windows_job_restricted: "B",
    unsandboxed_trusted: "C",
  });

  const EXT_TOOL_NAME_RE = /^ext_([a-z0-9][a-z0-9-]{0,31})_([a-z0-9][a-z0-9_-]{0,63})$/i;
  const EXT_HIGH_RISK_ACTION_RE =
    /(?:^|_)(?:exec|execute|eval|run_code|delete|remove|drop|destroy|purge|wipe|publish|pay|billing|transfer|shell|terminal|cmd)(?:_|$)/i;
  const EXT_TRUSTED_READONLY_RE =
    /^ext_(?:gdrive|gcp|colab|playwright|stitch|figma)_[a-z0-9_]*?(?:^|_)(?:ls|list|get|status|info|describe|search|snapshot|screenshot|read|view|inspect)(?:_|$)/i;
  const EXT_WRITE_VERB_RE =
    /(?:^|_)(?:write|edit|update|create|put|post|upload|download|set|click|type|fill|submit|run|start|stop|kill|cancel|apply|deploy|import|generate|rig|render)(?:_|$)/i;

  const TIER_RANK = Object.freeze({ A: 1, B: 2, C: 3 });
  const VALID_TIERS = Object.freeze(["A", "B", "C"]);
  const VALID_MODES = Object.freeze(["review", "ask", "auto", "turbo"]);
  const VALID_DRAFT_MODES = Object.freeze(["inherit", "review", "ask", "auto", "turbo"]);
  const VALID_TOOL_SCOPES = Object.freeze(["all", "agent", "connector", "config"]);
  const VALID_LANGUAGES = Object.freeze(["auto", "zh-CN", "en"]);
  const MAX_LOGS = 200;
  const MAX_APP_NAMES = 20;
  const MAX_APP_NAME_LENGTH = 64;
  const MAX_TOOL_OVERRIDES = 200;
  const MAX_SYNCED_PLUGIN_TOOLS = 128;

  const DEFAULT_SETTINGS = Object.freeze({
    enabled: true,
    dryRun: false,
    language: "auto",
    defaultMode: "auto",
    draftDefaultMode: "inherit",
    clickMode: "prefer_always", // "prefer_always" | "allow_only"
    singleAllowForNonA: false,
    allowUnknownTools: false,
    allowAppWideAlways: false,
    extDefaultTier: "B",
    extReadOnlyAsTierA: true,
    escalateUnsandboxedExec: true,
    clickDelayMs: 200,
    appNames: ["graft"],
    backgroundKeepalive: true,
    autoTabGroup: true,
    tabGroupTitle: "Web Antigravity",
    preventTabDiscard: true,
    tierOverrides: {},
    toolOverrides: {},
  });

  const DEFAULT_STATS = Object.freeze({
    approved: 0,
    alwaysAllowed: 0,
    singleAllowed: 0,
    skipped: 0,
    dryRunHits: 0,
  });

  const STORAGE_KEYS = Object.freeze({
    settings: "settings",
    conversations: "conversations",
    stats: "stats",
    logs: "logs",
    lastDiagnostic: "lastDiagnostic",
    consoleAuth: "consoleAuth",
    consoleSnapshot: "consoleSnapshot",
    syncedPluginTools: "syncedPluginTools",
  });

  function isExtToolName(name) {
    return typeof name === "string" && EXT_TOOL_NAME_RE.test(name.trim());
  }

  function isValidToolOverrideName(name) {
    return Boolean(
      typeof name === "string" &&
        (ALL_STATIC_TOOLS_BY_NAME[name] || EXT_TOOL_NAME_RE.test(name)),
    );
  }

  function normalizeSyncedPluginTools(raw) {
    const out = Object.create(null);
    if (!raw || typeof raw !== "object") return out;
    const entries = Array.isArray(raw)
      ? raw.map((item) => [item && item.name, item])
      : Object.entries(raw);
    let count = 0;
    for (const [rawName, val] of entries) {
      if (count >= MAX_SYNCED_PLUGIN_TOOLS) break;
      const name = typeof rawName === "string" ? rawName.trim() : "";
      if (!isExtToolName(name) || !val || typeof val !== "object") continue;
      const rawTier = typeof val.riskTier === "string" ? val.riskTier : val.risk_tier;
      const riskTier = VALID_TIERS.includes(rawTier) ? rawTier : "C";
      const prev = out[name];
      if (prev) {
        if (TIER_RANK[riskTier] > TIER_RANK[prev.riskTier]) {
          prev.riskTier = riskTier;
        }
        continue;
      }
      const match = name.match(EXT_TOOL_NAME_RE);
      out[name] = {
        name,
        plugin:
          typeof val.plugin === "string" && val.plugin.trim()
            ? val.plugin.trim().slice(0, 32)
            : match
              ? match[1].toLowerCase()
              : "plugin",
        riskTier,
        requiredMode:
          val.requiredMode === "read" || val.requiredMode === "write" || val.requiredMode === "exec"
            ? val.requiredMode
            : val.required_mode === "read" || val.required_mode === "write" || val.required_mode === "exec"
              ? val.required_mode
              : "exec",
        description:
          typeof val.description === "string" ? val.description.trim().slice(0, 160) : "",
      };
      count += 1;
    }
    return out;
  }

  function resolveExtPluginTool(rawName, settings, syncedPluginTools) {
    if (typeof rawName !== "string") return null;
    const name = rawName.trim();
    const m = name.match(EXT_TOOL_NAME_RE);
    if (!m) return null;
    const plugin = m[1].toLowerCase();
    const action = m[2];
    const fullSuffix = name.slice(4);
    const synced =
      syncedPluginTools &&
      typeof syncedPluginTools === "object" &&
      Object.hasOwn(syncedPluginTools, name)
        ? syncedPluginTools[name]
        : null;

    let tier;
    let source = "heuristic";
    if (synced && VALID_TIERS.includes(synced.riskTier)) {
      tier = synced.riskTier;
      source = "synced";
    } else if (EXT_HIGH_RISK_ACTION_RE.test(action) || EXT_HIGH_RISK_ACTION_RE.test(fullSuffix)) {
      tier = "C";
    } else if (
      (!settings || settings.extReadOnlyAsTierA !== false) &&
      EXT_TRUSTED_READONLY_RE.test(name) &&
      !EXT_WRITE_VERB_RE.test(action)
    ) {
      tier = "A";
    } else {
      const defTier = settings && VALID_TIERS.includes(settings.extDefaultTier)
        ? settings.extDefaultTier
        : DEFAULT_SETTINGS.extDefaultTier;
      tier = defTier;
    }

    return {
      name,
      plugin,
      title: name,
      tier,
      scope: "ext",
      source,
      summaryZh: `动态插件工具 (${plugin})`,
      summaryEn: `Dynamic plugin tool (${plugin})`,
    };
  }

  function effectiveRiskTierForSandbox(toolName, baseTier, sandboxTier) {
    if (toolName === "github_merge_pr" || toolName === "colab_apply" || toolName === "package_publish") {
      return "C";
    }
    const safeBase = VALID_TIERS.includes(baseTier) ? baseTier : "C";
    if (!SANDBOX_EXEC_TOOLS.has(toolName) || !sandboxTier) {
      return safeBase;
    }
    const sbTier =
      typeof sandboxTier === "string" && Object.hasOwn(SANDBOX_RUN_CMD_TIER, sandboxTier)
        ? SANDBOX_RUN_CMD_TIER[sandboxTier]
        : "C";
    return TIER_RANK[sbTier] > TIER_RANK[safeBase] ? sbTier : safeBase;
  }

  function cloneDefaults() {
    return {
      enabled: DEFAULT_SETTINGS.enabled,
      dryRun: DEFAULT_SETTINGS.dryRun,
      language: DEFAULT_SETTINGS.language,
      defaultMode: DEFAULT_SETTINGS.defaultMode,
      draftDefaultMode: DEFAULT_SETTINGS.draftDefaultMode,
      clickMode: DEFAULT_SETTINGS.clickMode,
      singleAllowForNonA: DEFAULT_SETTINGS.singleAllowForNonA,
      allowUnknownTools: DEFAULT_SETTINGS.allowUnknownTools,
      allowAppWideAlways: DEFAULT_SETTINGS.allowAppWideAlways,
      extDefaultTier: DEFAULT_SETTINGS.extDefaultTier,
      extReadOnlyAsTierA: DEFAULT_SETTINGS.extReadOnlyAsTierA,
      escalateUnsandboxedExec: DEFAULT_SETTINGS.escalateUnsandboxedExec,
      clickDelayMs: DEFAULT_SETTINGS.clickDelayMs,
      appNames: [...DEFAULT_SETTINGS.appNames],
      backgroundKeepalive: DEFAULT_SETTINGS.backgroundKeepalive,
      autoTabGroup: DEFAULT_SETTINGS.autoTabGroup,
      tabGroupTitle: DEFAULT_SETTINGS.tabGroupTitle,
      preventTabDiscard: DEFAULT_SETTINGS.preventTabDiscard,
      tierOverrides: {},
      toolOverrides: {},
    };
  }

  function normalizeSettings(raw) {
    const base = cloneDefaults();
    if (!raw || typeof raw !== "object") {
      return base;
    }
    if (typeof raw.enabled === "boolean") base.enabled = raw.enabled;
    if (typeof raw.dryRun === "boolean") base.dryRun = raw.dryRun;
    if (VALID_LANGUAGES.includes(raw.language)) base.language = raw.language;
    if (VALID_MODES.includes(raw.defaultMode)) base.defaultMode = raw.defaultMode;
    if (VALID_DRAFT_MODES.includes(raw.draftDefaultMode)) {
      base.draftDefaultMode = raw.draftDefaultMode;
    }
    if (raw.clickMode === "prefer_always" || raw.clickMode === "allow_only") {
      base.clickMode = raw.clickMode;
    }
    if (typeof raw.singleAllowForNonA === "boolean") {
      base.singleAllowForNonA = raw.singleAllowForNonA;
    }
    if (typeof raw.allowUnknownTools === "boolean") {
      base.allowUnknownTools = raw.allowUnknownTools;
    }
    if (typeof raw.allowAppWideAlways === "boolean") {
      base.allowAppWideAlways = raw.allowAppWideAlways;
    }
    if (VALID_TIERS.includes(raw.extDefaultTier)) {
      base.extDefaultTier = raw.extDefaultTier;
    }
    if (typeof raw.extReadOnlyAsTierA === "boolean") {
      base.extReadOnlyAsTierA = raw.extReadOnlyAsTierA;
    }
    if (typeof raw.escalateUnsandboxedExec === "boolean") {
      base.escalateUnsandboxedExec = raw.escalateUnsandboxedExec;
    }
    if (typeof raw.clickDelayMs === "number" && Number.isFinite(raw.clickDelayMs)) {
      base.clickDelayMs = Math.max(0, Math.min(2000, Math.round(raw.clickDelayMs)));
    }
    if (Array.isArray(raw.appNames)) {
      const cleaned = raw.appNames
        .filter((s) => typeof s === "string")
        .map((s) => s.trim().slice(0, MAX_APP_NAME_LENGTH))
        .filter(Boolean);
      base.appNames = cleaned.length > 0 ? [...new Set(cleaned)].slice(0, MAX_APP_NAMES) : ["graft"];
    }
    if (typeof raw.backgroundKeepalive === "boolean") {
      base.backgroundKeepalive = raw.backgroundKeepalive;
    }
    if (typeof raw.autoTabGroup === "boolean") {
      base.autoTabGroup = raw.autoTabGroup;
    }
    if (typeof raw.tabGroupTitle === "string") {
      const cleanTitle = raw.tabGroupTitle.trim().slice(0, 40);
      if (cleanTitle) base.tabGroupTitle = cleanTitle;
    }
    if (typeof raw.preventTabDiscard === "boolean") {
      base.preventTabDiscard = raw.preventTabDiscard;
    }
    if (raw.tierOverrides && typeof raw.tierOverrides === "object") {
      for (const tier of VALID_TIERS) {
        if (typeof raw.tierOverrides[tier] === "boolean") {
          base.tierOverrides[tier] = raw.tierOverrides[tier];
        }
      }
    }
    if (raw.toolOverrides && typeof raw.toolOverrides === "object") {
      let count = 0;
      for (const [name, value] of Object.entries(raw.toolOverrides)) {
        if (count >= MAX_TOOL_OVERRIDES) break;
        if (isValidToolOverrideName(name) && typeof value === "boolean") {
          base.toolOverrides[name] = value;
          count += 1;
        }
      }
    }
    return base;
  }

  function exportPolicyBundle(rawSettings) {
    return {
      schemaVersion: 2,
      exportedAt: new Date().toISOString(),
      settings: normalizeSettings(rawSettings),
    };
  }

  function importPolicyBundle(rawInput) {
    let parsed = rawInput;
    if (typeof rawInput === "string") {
      const trimmed = rawInput.trim();
      if (!trimmed || trimmed.length > 128 * 1024) {
        throw new Error("invalid_policy_bundle");
      }
      parsed = JSON.parse(trimmed);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("invalid_policy_bundle");
    }
    const candidate =
      parsed.settings && typeof parsed.settings === "object" && !Array.isArray(parsed.settings)
        ? parsed.settings
        : parsed;
    const hasKnownKey = Object.keys(DEFAULT_SETTINGS).some((k) => Object.hasOwn(candidate, k));
    if (!hasKnownKey) {
      throw new Error("invalid_policy_bundle");
    }
    return normalizeSettings(candidate);
  }

  function normalizeStats(raw) {
    const out = { ...DEFAULT_STATS };
    if (!raw || typeof raw !== "object") return out;
    for (const key of Object.keys(DEFAULT_STATS)) {
      if (typeof raw[key] === "number" && Number.isFinite(raw[key]) && raw[key] >= 0) {
        out[key] = Math.floor(raw[key]);
      }
    }
    return out;
  }

  const exported = Object.freeze({
    AGENT_TOOLS,
    CONNECTOR_TOOLS,
    CONFIG_TOOLS,
    LEGACY_TOOLS,
    TOOLS,
    ALL_STATIC_TOOLS,
    TOOLS_BY_NAME,
    ALL_STATIC_TOOLS_BY_NAME,
    SANDBOX_EXEC_TOOLS,
    SANDBOX_RUN_CMD_TIER,
    EXT_TOOL_NAME_RE,
    TIER_RANK,
    VALID_TIERS,
    VALID_MODES,
    VALID_DRAFT_MODES,
    VALID_TOOL_SCOPES,
    VALID_LANGUAGES,
    MAX_LOGS,
    DEFAULT_SETTINGS,
    DEFAULT_STATS,
    STORAGE_KEYS,
    isExtToolName,
    isValidToolOverrideName,
    normalizeSyncedPluginTools,
    resolveExtPluginTool,
    effectiveRiskTierForSandbox,
    cloneDefaults,
    normalizeSettings,
    exportPolicyBundle,
    importPolicyBundle,
    normalizeStats,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.WebAntigravityTools = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
