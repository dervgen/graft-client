(function initWebAntigravityTools(root) {
  "use strict";

  // Canonical 54 agent MCP tools mirrored from graft-common/toolspec/catalog.go & protocol/tools.json.
  // Tiers reflect local sandbox blast radius:
  //   A (33): read-only inspection & isolated/local workspace operations
  //   B (18): destructive workdir/sandbox cleanup, deps/custom commands, local actions, remote tasks & external ops
  //   C  (3): package publish, irreversible merges & paid GPU VM allocation
  const TOOLS = Object.freeze([
    // Tier A — Read-only & local/isolated (33)
    Object.freeze({ name: "list_workspaces", title: "List Workspaces", tier: "A", summaryZh: "列出基线工作区与能力", summaryEn: "List baseline workspaces and capabilities" }),
    Object.freeze({ name: "fork_workspace", title: "Fork Workspace", tier: "A", summaryZh: "派生隔离会话工作区", summaryEn: "Fork isolated session workspace" }),
    Object.freeze({ name: "create_workdir", title: "Create Workdir", tier: "A", summaryZh: "创建多仓隔离工作目录", summaryEn: "Create isolated multi-repo session workdir" }),
    Object.freeze({ name: "workspace_context", title: "Workspace Context", tier: "A", summaryZh: "读取规则、技能、工具链与配方", summaryEn: "Read rules, skills, toolchains, and recipes" }),
    Object.freeze({ name: "list_files", title: "List Files", tier: "A", summaryZh: "列出目录文件", summaryEn: "List files in directory" }),
    Object.freeze({ name: "read_file", title: "Read File", tier: "A", summaryZh: "读取文件或图片", summaryEn: "Read text file or image" }),
    Object.freeze({ name: "search_text", title: "Search Text", tier: "A", summaryZh: "搜索代码与文档", summaryEn: "Search code and documentation" }),
    Object.freeze({ name: "inspect_file", title: "Inspect File", tier: "A", summaryZh: "纯 Go 文件元数据/哈希/行数/结构化查询", summaryEn: "Pure-Go file metadata, hash, wc, diff, and JSON/YAML query" }),
    Object.freeze({ name: "git_inspect", title: "Inspect Git", tier: "A", summaryZh: "查看 Git 状态与 Diff", summaryEn: "Inspect Git status and diffs" }),
    Object.freeze({ name: "edit_file", title: "Edit File", tier: "A", summaryZh: "编辑隔离工作区文件", summaryEn: "Edit files in isolated workspace" }),
    Object.freeze({ name: "workspace_notes", title: "Workspace Notes", tier: "A", summaryZh: "读写工作区外挂便签", summaryEn: "Read or write workspace notes" }),
    Object.freeze({ name: "run_tests", title: "Run Tests", tier: "A", summaryZh: "运行分类受限的测试套件", summaryEn: "Run categorized test suites in sandbox" }),
    Object.freeze({ name: "run_check", title: "Run Checks", tier: "A", summaryZh: "只读运行 Lint/类型/Vet/安全检查", summaryEn: "Run read-only lint, typecheck, vet, and security checks" }),
    Object.freeze({ name: "format_code", title: "Format Code", tier: "A", summaryZh: "按白名单格式化代码", summaryEn: "Format source files with allowlisted formatter" }),
    Object.freeze({ name: "build_project", title: "Build Project", tier: "A", summaryZh: "在隔离沙箱中编译构建项目", summaryEn: "Build project targets in sandbox" }),
    Object.freeze({ name: "run_recipe", title: "Run Project Recipe", tier: "A", summaryZh: "执行已探测的 just/make/package.json 配方", summaryEn: "Execute declared just/make/task/package.json recipe" }),
    Object.freeze({ name: "task_status", title: "Poll Task Status", tier: "A", summaryZh: "只读轮询异步任务状态与日志", summaryEn: "Poll async task status and logs" }),
    Object.freeze({ name: "task_cancel", title: "Cancel Background Task", tier: "A", summaryZh: "终止本地或远端异步任务", summaryEn: "Cancel local or remote background task" }),
    Object.freeze({ name: "github_list_repos", title: "List GitHub Repos", tier: "A", summaryZh: "列出可访问 GitHub 仓库", summaryEn: "List accessible GitHub repositories" }),
    Object.freeze({ name: "github_clone", title: "Clone GitHub Repo", tier: "A", summaryZh: "克隆仓库到隔离工作区", summaryEn: "Clone repo into isolated workspace" }),
    Object.freeze({ name: "github_pr_status", title: "GitHub PR Status", tier: "A", summaryZh: "查询 PR 状态与 CI", summaryEn: "Query PR status and checks" }),
    Object.freeze({ name: "github_issue", title: "Inspect GitHub Issues", tier: "A", summaryZh: "查看 Issue 与评论", summaryEn: "Inspect GitHub issues and comments" }),
    Object.freeze({ name: "github_rebase", title: "Rebase Workspace Branch", tier: "A", summaryZh: "在隔离分支执行 rebase", summaryEn: "Rebase isolated workspace branch" }),
    Object.freeze({ name: "github_actions", title: "GitHub Actions & CI Workflows", tier: "A", summaryZh: "查看或管理 Actions 工作流与日志", summaryEn: "Inspect or control GitHub Actions workflows and logs" }),
    Object.freeze({ name: "github_search", title: "Search GitHub Issues, PRs & Code", tier: "A", summaryZh: "搜索 GitHub Issue、PR 与代码", summaryEn: "Search GitHub issues, PRs, and code" }),
    Object.freeze({ name: "init_workspace_env", title: "Initialize Workspace Dev Env", tier: "A", summaryZh: "绑定共享缓存与锁文件预热", summaryEn: "Attach shared caches and prewarm lockfiles" }),
    Object.freeze({ name: "dev_env", title: "Manage Dev Environment, Toolchains & Mirrors", tier: "A", summaryZh: "诊断工具链、镜像/代理并管理受控安装", summaryEn: "Inspect toolchains, mirrors/proxies, and curated installs" }),
    Object.freeze({ name: "ssh_list_targets", title: "List SSH Targets", tier: "A", summaryZh: "列出 SSH 靶机摘要", summaryEn: "List allowlisted SSH targets" }),
    Object.freeze({ name: "colab_list", title: "List Colab Accounts & Leases", tier: "A", summaryZh: "列出 Colab 账号与租约", summaryEn: "List Colab accounts and active leases" }),
    Object.freeze({ name: "fleet_manage", title: "Manage Repo Fleets", tier: "A", summaryZh: "管理 Fleet 与基线同步", summaryEn: "Manage repo fleets and baseline sync" }),
    Object.freeze({ name: "fleet_inspect", title: "Inspect Repo Fleet", tier: "A", summaryZh: "跨仓只读总览与搜索", summaryEn: "Read-only cross-repo overview and search" }),
    Object.freeze({ name: "review_ledger", title: "Cross-Repo Review Ledger", tier: "A", summaryZh: "读写跨仓审查账本", summaryEn: "Read or update cross-repo review ledger" }),
    Object.freeze({ name: "list_actions", title: "List Actions", tier: "A", summaryZh: "列出本机扩展与仓库 Playbook 动作", summaryEn: "List local extensions and repo playbook actions" }),

    // Tier B — Destructive cleanup, deps/custom scripts, local actions, remote execution & external ops (18)
    Object.freeze({ name: "add_worktree", title: "Add Worktree", tier: "B", summaryZh: "向工作目录挂载可写 worktree", summaryEn: "Attach writable worktree to workdir" }),
    Object.freeze({ name: "remove_worktree", title: "Remove Worktree", tier: "B", summaryZh: "移除工作目录内的可写 worktree", summaryEn: "Remove writable worktree from workdir" }),
    Object.freeze({ name: "delete_workdir", title: "Delete Workdir", tier: "B", summaryZh: "删除整个工作目录及挂载 worktree", summaryEn: "Delete entire workdir and attached worktrees" }),
    Object.freeze({ name: "prune_workdirs", title: "Prune Workdirs", tier: "B", summaryZh: "清理过期或已合入工作目录", summaryEn: "Prune expired or merged workdirs" }),
    Object.freeze({ name: "sandbox_manage", title: "Manage Sandbox & Workspaces", tier: "B", summaryZh: "维护沙箱工作区（列出/清理/限制/置顶/GC）", summaryEn: "Maintain sandbox workspaces (list, cleanup, limits, pin, GC)" }),
    Object.freeze({ name: "git_manage", title: "Manage Local Git", tier: "B", summaryZh: "执行受护栏约束的本地 Git 操作", summaryEn: "Run guarded host local Git operations" }),
    Object.freeze({ name: "manage_deps", title: "Manage Dependencies", tier: "B", summaryZh: "锁文件依赖检查与安全同步", summaryEn: "Verify or safely sync locked dependencies" }),
    Object.freeze({ name: "run_custom", title: "Run Custom Command", tier: "B", summaryZh: "执行 agent.json 预注册具名命令", summaryEn: "Run pre-registered custom_commands alias" }),
    Object.freeze({ name: "run_action", title: "Run Local Action", tier: "B", summaryZh: "执行已签收的本机扩展或仓库 Playbook 动作", summaryEn: "Run a trusted local extension or repo playbook action" }),
    Object.freeze({ name: "github_submit_pr", title: "Submit GitHub PR", tier: "B", summaryZh: "推送特性分支并创建/更新 PR", summaryEn: "Push feature branch and create/update PR" }),
    Object.freeze({ name: "github_pr_comment", title: "Comment on GitHub PR", tier: "B", summaryZh: "发表或回复 PR 评论", summaryEn: "Post or reply to PR comments" }),
    Object.freeze({ name: "github_issue_manage", title: "Manage GitHub Issues", tier: "B", summaryZh: "创建、编辑、评论或开关 Issue", summaryEn: "Create, edit, comment, close, or reopen issues" }),
    Object.freeze({ name: "github_pr_manage", title: "Manage GitHub Pull Request", tier: "B", summaryZh: "编辑 PR 元数据、审阅人或草稿状态", summaryEn: "Manage PR metadata, reviewers, draft state, and updates" }),
    Object.freeze({ name: "github_pr_review", title: "Review GitHub Pull Request", tier: "B", summaryZh: "提交 PR 审查、行级评论与解决讨论", summaryEn: "Submit PR reviews, inline comments, and resolve threads" }),
    Object.freeze({ name: "github_release", title: "Manage GitHub Releases", tier: "B", summaryZh: "管理 GitHub Release 草稿与资产", summaryEn: "Manage GitHub release drafts and assets" }),
    Object.freeze({ name: "ssh_run_task", title: "Run Task via SSH Target", tier: "B", summaryZh: "在白名单 SSH 靶机执行分类任务", summaryEn: "Run categorized task on allowlisted SSH target" }),
    Object.freeze({ name: "colab_run_task", title: "Run Task on Colab Lease", tier: "B", summaryZh: "在已租用 Colab VM 执行分类任务", summaryEn: "Run categorized task on leased Colab VM" }),
    Object.freeze({ name: "colab_release", title: "Release Colab Lease", tier: "B", summaryZh: "停止并释放 Colab VM", summaryEn: "Stop and release Colab VM lease" }),

    // Tier C — Package publish, irreversible merges & paid compute allocation (3)
    Object.freeze({ name: "package_publish", title: "Publish Package / Registry Release", tier: "C", summaryZh: "预检、演练或发布软件制品包", summaryEn: "Preflight, dry-run, or publish versioned packages" }),
    Object.freeze({ name: "github_merge_pr", title: "Merge GitHub PR", tier: "C", summaryZh: "不可逆合入目标分支", summaryEn: "Irreversibly merge PR into target branch" }),
    Object.freeze({ name: "colab_apply", title: "Apply Colab Runtime Lease", tier: "C", summaryZh: "申请计费 Colab VM（含高价 GPU）", summaryEn: "Allocate billed Colab VM (incl. GPUs)" }),
  ]);

  const TOOLS_BY_NAME = Object.freeze(
    TOOLS.reduce((acc, tool) => {
      acc[tool.name] = tool;
      return acc;
    }, Object.create(null)),
  );

  const TIER_RANK = Object.freeze({ A: 1, B: 2, C: 3 });
  const VALID_TIERS = Object.freeze(["A", "B", "C"]);
  const VALID_MODES = Object.freeze(["review", "ask", "auto", "turbo"]);
  const VALID_LANGUAGES = Object.freeze(["auto", "zh-CN", "en"]);
  const MAX_LOGS = 200;
  const MAX_APP_NAMES = 20;
  const MAX_APP_NAME_LENGTH = 64;

  const DEFAULT_SETTINGS = Object.freeze({
    enabled: true,
    dryRun: false,
    language: "auto",
    defaultMode: "auto",
    clickMode: "prefer_always", // "prefer_always" | "allow_only"
    singleAllowForNonA: false,
    allowUnknownTools: false,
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
  });

  function cloneDefaults() {
    return {
      enabled: DEFAULT_SETTINGS.enabled,
      dryRun: DEFAULT_SETTINGS.dryRun,
      language: DEFAULT_SETTINGS.language,
      defaultMode: DEFAULT_SETTINGS.defaultMode,
      clickMode: DEFAULT_SETTINGS.clickMode,
      singleAllowForNonA: DEFAULT_SETTINGS.singleAllowForNonA,
      allowUnknownTools: DEFAULT_SETTINGS.allowUnknownTools,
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
    if (raw.clickMode === "prefer_always" || raw.clickMode === "allow_only") {
      base.clickMode = raw.clickMode;
    }
    if (typeof raw.singleAllowForNonA === "boolean") {
      base.singleAllowForNonA = raw.singleAllowForNonA;
    }
    if (typeof raw.allowUnknownTools === "boolean") {
      base.allowUnknownTools = raw.allowUnknownTools;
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
      for (const [name, value] of Object.entries(raw.toolOverrides)) {
        if (TOOLS_BY_NAME[name] && typeof value === "boolean") {
          base.toolOverrides[name] = value;
        }
      }
    }
    return base;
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
    TOOLS,
    TOOLS_BY_NAME,
    TIER_RANK,
    VALID_TIERS,
    VALID_MODES,
    VALID_LANGUAGES,
    MAX_LOGS,
    DEFAULT_SETTINGS,
    DEFAULT_STATS,
    STORAGE_KEYS,
    cloneDefaults,
    normalizeSettings,
    normalizeStats,
  });

  if (typeof module !== "undefined" && module.exports) {
    module.exports = exported;
  }
  root.WebAntigravityTools = exported;
})(typeof globalThis !== "undefined" ? globalThis : self);
