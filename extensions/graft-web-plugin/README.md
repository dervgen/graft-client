# graft-web-plugin

零构建依赖的 **Manifest V3** Chrome 侧边栏（Side Panel）扩展（`minimum_chrome_version: 114`），面向 `https://gemini.google.com/*` 上的 `graft` MCP 工具确认弹窗，提供四档权限模式、按对话覆盖与监控、受控后台防节流保活、标签组防休眠，以及中英双语（`zh-CN` / `en`）审批时间线与诊断快照。

Zero-build **Manifest V3** Chrome Side Panel extension (`minimum_chrome_version: 114`) for `graft` MCP confirmation dialogs on `https://gemini.google.com/*`, with 4-tier permission modes, per-conversation overrides and tracking, controlled background tab keepalive, tab group & Memory Saver protection, and a bilingual (`zh-CN` / `en`) approval timeline with diagnostics.

> 说明：本扩展位于 `graft-client/extensions/graft-web-plugin/`，服务端设计文档（RFC-0010）、维护 Skill 与安装指南位于私有/服务端仓库 `graft-server`。

## 安全与合规边界 / Security Guarantees

- **零 RPC 拦截 / Zero RPC interception**：不 patch `window.fetch` / `XMLHttpRequest.prototype`，不访问 Cookie、CDP、GraphQL 或 `BardChatUi` / WebChannel。
- **最小权限 / Minimal permissions**：仅声明 `permissions: ["storage", "sidePanel", "alarms", "tabGroups"]` 与 `host_permissions: ["https://gemini.google.com/*"]`（`tab.url` / `tab.title` 仅对 Gemini 域名可见，无需 `tabs` 全局权限）；`optional_host_permissions: ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"]` 仅为未来按需配对控制台预留，`background/console-client.js` 默认**未接入** `service-worker.js`。当前运行时零外部联网、零遥测上报、零 `eval()` / `new Function()` / `.innerHTML` / 内联脚本。
- **严格作用域防误点 / Strict dialog scoping**：强制匹配显式 `appNames`（默认 `["graft"]`）、清洗不可见/bidi Unicode 字符、遍历开放 Shadow DOM 与 `<slot>` 并按行内无空格/块级空格拼接（防止拆分 `<span>` 或隐藏 Shadow DOM 绕过风险检测）、跳过 `pre`/`code`/`textarea`/`contenteditable` 与隐藏 DOM、忽略「不再提示 / Don't ask again」伪否定兄弟按钮、拦截宽泛「始终允许」后缀、未知工具强制降级为单次允许、多工具按最高风险档裁决，并在延迟点击前二次同步 SPA 路由与 DOM 重算（`policyEpoch` + fresh DOM evaluation）。
- **不替代服务端门禁 / Server gates intact**：客户端自动确认仅减少重复点击，不会绕过服务端 `bwrap` 沙箱、`os.OpenRoot`、`E_BASELINE_IMMUTABLE`、`E_PROTECTED_BRANCH`、`confirm=true`（`github_merge_pr` / 高价 Colab GPU）与 `head_sha` 乐观锁。

## 四档模式 ↔ `graft` 53 个工具 A/B/C 映射

| 模式 / Mode | A 档 (33) | B 档 (17) | C 档 (3: `package_publish`, `github_merge_pr`, `colab_apply`) | 后台保活与标签组 |
|---|---|---|---|---|
| **Review（审查）** | 人工确认 | 人工确认 | 人工确认 | **无条件关闭**（忽略档位与单工具覆写） |
| **Ask（询问）** | 自动，**仅单次允许** | 人工确认 | 人工确认 | 保活按开关；不强制归组 |
| **Auto（自动，默认）** | 自动，优先「始终允许」 | 人工确认 | 人工确认 | 保活按开关；不强制归组 |
| **Turbo（全速）** | 自动，优先「始终允许」 | 自动（可关） | **自动（可关）** | 自动加入标签组 + 防休眠 + 保活 |

### 53 个工具分档明细（镜像自 `protocol/tools.json` 与 `shared/tools.js`）

- **A 档（33）**：`list_workspaces`, `fork_workspace`, `create_workdir`, `workspace_context`, `list_files`, `read_file`, `search_text`, `inspect_file`, `git_inspect`, `edit_file`, `workspace_notes`, `run_tests`, `run_check`, `format_code`, `build_project`, `run_recipe`, `task_status`, `task_cancel`, `github_list_repos`, `github_clone`, `github_pr_status`, `github_issue`, `github_rebase`, `github_actions`, `github_search`, `init_workspace_env`, `dev_env`, `ssh_list_targets`, `colab_list`, `fleet_manage`, `fleet_inspect`, `review_ledger`, `list_actions`
- **B 档（17）**：`add_worktree`, `remove_worktree`, `delete_workdir`, `prune_workdirs`, `git_manage`, `manage_deps`, `run_custom`, `run_action`, `github_submit_pr`, `github_pr_comment`, `github_issue_manage`, `github_pr_manage`, `github_pr_review`, `github_release`, `ssh_run_task`, `colab_run_task`, `colab_release`
- **C 档（3）**：`package_publish`, `github_merge_pr`, `colab_apply`

## 侧边栏四标签页 / Side Panel Tabs

1. **会话 / Tasks**：查看当前活动 Gemini 对话的脚本挂载状态，按对话切换 `Review / Ask / Auto / Turbo`、开启「加入监控组」、一键归组、管理最多 100 条已记录/置顶对话（聚焦、移除并解除归组），或按 URL / 对话 ID 手动添加（支持 `/u/<n>/app/<cid>` 多账号路径）。
2. **权限 / Policy**：切换全局默认四档模式，调整按钮点击模式（优先「始终允许」/ 仅单次允许）、B/C 档仅点单次允许、Dry-Run 模拟模式、未知工具放行开关、点击延迟（`0..2000 ms`，默认 `200 ms`）、应用标识（默认 `graft`），以及可筛选的 A/B/C 档总开关与 53 个单工具覆写。
3. **历史 / History**：展示已放行 / 始终允许 / 允许一次 / 已跳过与 Dry-Run 统计，支持按对话范围、动作与档位筛选最多 200 条记录，并提供「立即重扫」「复制诊断」「清空日志」。
4. **设置 / Settings**：切换显示语言（跟随浏览器 / 简体中文 / English）、后台标签页防节流保活（`page-bridge.js` 受控可见性 / 停滞 `rAF` / `IntersectionObserver` / 共享 Web Lock + `chrome.alarms` 30s 唤醒）、自动归组与标签组标题（默认 `Web Antigravity`，`cyan`）、防内存节省模式休眠（`autoDiscardable: false`），以及恢复默认设置。

## 安装与从旧版升级 / Installation & Migration

> **Post-M4 说明**：服务端 `graft-console` 不再内嵌旧版 `web-antigravity.zip` 下载；请直接从本仓库加载未打包扩展目录。

### 方式 A：从本仓库源码直接加载（推荐）
1. 克隆或下载 [`dervgen/graft-client`](https://github.com/dervgen/graft-client)；
2. 打开 Chrome 访问 `chrome://extensions` → 开启右上角 **开发者模式 / Developer mode** → **加载已解压的扩展程序 / Load unpacked**，选择 `extensions/graft-web-plugin`。

### 从旧版 `dervgen-graft-auto-allow` 升级
旧版 `extensions/dervgen-graft-auto-allow` Popup 插件已在 PR #158 中由 `web-antigravity`（现 `graft-web-plugin`）替代：请先在 `chrome://extensions` 中移除或禁用旧插件，再加载 `extensions/graft-web-plugin` 并刷新所有已打开的 Gemini 标签页，以避免两个插件同时监听同一确认弹窗。

> **重要**：安装或重载扩展前已打开的 Gemini 标签页需刷新一次以挂载 `page-bridge.js` 与 `content.js`；未挂载时 Side Panel 会显示提示徽标。

## 排错与诊断 / Troubleshooting

- **确认弹窗未被自动处理**：打开 Side Panel **权限** 开启 **Dry-Run**，切到 **历史 → 立即重扫**，再点击 **复制诊断** 获取脱敏快照（含候选容器标签、可见按钮与跳过原因如 `unknown_tool` / `blocked_by_policy` / `always_allow_scope_too_broad` / `review_mode`）。
- **工具栏点击未打开侧边栏**：确认使用 Chrome 114+，且扩展未与其他弹窗冲突；必要时在 `chrome://extensions` 点击重载按钮。
- **后台对话响应变慢**：确认当前对话非 `Review` 模式、全局 `启用` 与「设置 → 后台标签页防节流保活」已开启；如需防 Memory Saver 丢弃，勾选「加入监控组」或切换至 `Turbo`。
- **徽章含义**：灰底 `OFF` = 全局已暂停；琥珀底 `DRY` = Dry-Run 模拟模式；青绿底数字 = 累计自动放行次数（上限显示 `999+`）。

## 开发、打包与校验 / Development & Validation

```bash
# 运行扩展单测与 MV3/CSP/i18n/零 RPC 校验（Node 22+，62 项单测与运行时回归）
node --test extensions/graft-web-plugin/test/*.test.mjs
node extensions/graft-web-plugin/test/validate.mjs

# 可选：运行真实 Chrome MV3 端到端测试（零 npm 依赖，自动使用本机 Chrome 或 CHROME_PATH）
node extensions/graft-web-plugin/test/e2e-chrome.mjs
```

`validate.mjs` 会校验 MV3 `manifest.json`、图标真实 IHDR 尺寸、`openPanelOnActionClick: true`（拦截 `openPanelOnActionIconClick` 拼写错误）、UTF-8 无 BOM + `LF` 换行、CSP 安全、零 `fetch`/`XHR`/`BardChatUi` hook、`_locales/{en,zh_CN}` 与 `shared/i18n.js` 键完整性，以及与 `github.com/dervgen/graft-common/toolspec/catalog.go`、`protocol/tools.json` 和 `protocol/contract.json` 的零漂移同步。
