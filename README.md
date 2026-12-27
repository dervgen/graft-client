# graft-client

**`graft` 开源客户端（Apache-2.0）** — 通过**仅出站 HTTPS 隧道**把你的本机开发机（Windows / macOS / Linux）安全接入 **Gemini Web（`gemini.google.com`）**，让网页端 Gemini 直接在你的权限边界内读仓、改代码、跑测试、提 PR 与调用本地 MCP 插件，同时让**源码、凭证、审计库与日志 100% 留存本机**。

> - **托管控制面与在线文档**：[`https://graft.somlab.top`](https://graft.somlab.top/) · [安装指南](https://graft.somlab.top/install.html) · [最佳实践](https://graft.somlab.top/best-practices.html)
> - **核心特点**：单二进制零 CGO（`v1.13.0`） · 零入站端口 · **53 项核心开发工具** · **23 项开源 MCP 预设**（默认全关） · 自动注入 `AGENTS.md` / `global_rules` / `rule_hints` / `skills_index`（逼近 Antigravity 体验）

---

## 1. 工作原理（30 秒看懂）

```mermaid
flowchart LR
  Web["Gemini Web\n(gemini.google.com)\nCustom MCP + graft-dev Skill + Saved Info"]
  Console["graft-console\n(graft.somlab.top)\nOAuth 2.1 · 控制面 · 零源码落盘"]
  subgraph Local["开发者本机 (源码 · 密钥 · SQLite 审计库 100% 本地)"]
    Agent["graft-agent (CLI, 必需)\n单二进制零 CGO · 仅出站 HTTPS"]
    Rules["~/.graft-agent/AGENTS.md\n仓库 AGENTS.md / .agents/rules\n(首跳 & 路径自动去重注入)"]
    Opt["可选组件\ndesktop/ Electron UI · 23 项 MCP 插件"]
  end
  Ext["可选 Chrome MV3 侧边栏\nextensions/graft-web-plugin\n(零 RPC 拦截 · 四档确认)"]

  Web -- "Streamable HTTP (/mcp/dev/v1)" --> Console
  Agent -- "仅出站 HTTPS (SSE + POST)" --> Console
  Agent --> Rules
  Agent -. "按需拉起" .-> Opt
  Ext -. "本地弹窗辅助" .-> Web
```

- **本地优先安全**：`agent.json`、`agent.token`、`git-hosts.enc`（AES-256-GCM）、SSH 私钥、代码与 `logs/agent.db`（SQLite WAL）仅存本机，永不上传控制面。
- **接近 Antigravity 的自动上下文机制（双重保障）**：
  - **系统层**：本机 `~/.graft-agent/AGENTS.md`（Windows：`%APPDATA%\graft-agent\AGENTS.md`）实时热读免重启；进入工作区或读写文件时，自动按会话去重注入 `global_rules`、根目录与祖先 `AGENTS.md`/`GEMINI.md`/`CLAUDE.md`、`always_on`/`glob` `.agents/rules/*.md`、`dir_guidance` 与 `.agents/skills` 索引。
  - **Gemini Web 侧**：搭配 `graft-dev` Skill 与 **Saved Info（个人全局指令）**，即使跳过 `workspace_context` 也能稳定遵守项目规范。

---

## 2. Playbook：使用 Antigravity + Playwright 一键完成 Web Gemini 完整配置（推荐）

本 Playbook 面向 **Antigravity（搭配 Playwright / 内置浏览器能力）** 设计：由 Agent 自动完成**本机 `graft-agent` 安装、全局 `AGENTS.md` 初始化、与控制面配对、下载 `graft-dev-skill.zip`，并驱动浏览器完成 `gemini.google.com` 的 Custom MCP + Skill + Saved Info 全套配置与冒烟验证**。

### 前置与人机安全边界（重要）

1. **人机分段，绝不绕过鉴权**：凡涉及 **Google 账号登录、OIDC 登录、OAuth 2.1 授权批准、二次验证或 CAPTCHA**，Antigravity + Playwright 必须暂停并提示你直接在浏览器窗口亲手完成，严禁代填密码、抓取 Cookie 或绕过人机校验。
2. **Playwright 浏览器模式建议**：Google 登录会拒绝裸无痕 Playwright Chromium。请优先使用 **Antigravity 内置 Browser**，或在 Playwright 中连接已登录的本机 Chrome Persistent Profile / `--remote-debugging-port`（绝不把登录态目录提交到 Git）。

### 直接复制给 Antigravity 的完整 Playbook 提示词

将下面整段提示词发给 **Antigravity**（按需替换 `<工作区根目录>` 与 `<机器名>`）：

```text
请帮我使用本地终端 + Playwright（或内置浏览器）完成 graft-client 安装与 Web Gemini（gemini.google.com）的完整配置。
目标配置：
- 控制台地址：https://graft.somlab.top
- MCP 端点：https://graft.somlab.top/mcp/dev/v1
- 允许根目录：<工作区根目录，例如 H:\dev 或 ~/dev>
- 机器名称：<机器名，例如 my-dev-box>
- 可选组件：按需开启 [ ] Chrome 侧边栏插件  [ ] Electron 桌面端

请严格按以下 5 个阶段执行，遇到登录/OAuth 授权/验证码时一律暂停等我手动确认，严禁代填密码、读 Cookie 或回显任何 token/密钥：

【Phase 1：安装本机 graft-agent 并初始化全局 AGENTS.md】
1. 识别当前 OS 与架构，下载并校验 SHA256SUMS 安装 graft-agent v1.13.0（或在本仓 CGO_ENABLED=0 编译 ./bin/graft-agent），运行 `graft-agent version` 与 `graft-agent doctor`。
2. 配置允许根目录与默认安全上限：
   `graft-agent config set --add-allowed-root "<工作区根目录>" --max-mode write`（如为 Linux 且已装 bwrap，可设为 `--max-mode exec`）。
3. 检查用户全局规则文件（Windows `%APPDATA%\graft-agent\AGENTS.md`，macOS/Linux `~/.graft-agent/AGENTS.md`）；若不存在，写入 README 中的默认精简模板（UTF-8 无 BOM + LF，≤ 2 KiB，不含任何密钥），并再次运行 `graft-agent doctor` 确认 `global_rules=... (loaded ...)`。

【Phase 2：设备配对 + 导出 graft-dev-skill.zip】
4. 执行 `graft-agent login --console https://graft.somlab.top --name "<机器名>"`，获取终端输出的配对码 `XXXX-XXXX` 与确认 URL `https://graft.somlab.top/console/pair?code=XXXX-XXXX`。
5. 使用 Playwright / 浏览器打开该配对 URL：
   - 若跳转到 OIDC/社交登录页，暂停让我手动登录并批准配对；
   - 我确认后，点击/核验配对成功，并验证 `graft-agent status --verify` 返回 `paired: true`。
6. 在已登录的控制台页面（`/console/` → Onboarding → Gemini Skill）下载 `graft-dev-skill.zip` 到临时目录（记录本地绝对路径供 Phase 3 上传）。
7. 安装或启动后台隧道：`graft-agent service install`（或先以后台 `graft-agent daemon` 启动并验证在线状态）。

【Phase 3：用 Playwright / 浏览器完成 Gemini Web 三件套配置】
8. 打开 `https://gemini.google.com`（若未登录 Google 账号，暂停等我手动登录）：
   - (A) 接入远程 MCP：进入 **Settings（设置）→ Connected Apps（已关联应用）→ Add Custom MCP Server**，填写：
     * Name: `graft`（建议使用全小写，方便在对话中直接输入 `@graft`）
     * MCP Server URL: `https://graft.somlab.top/mcp/dev/v1`
     * Transport: `Streamable HTTP`
     * Authentication: `OAuth 2.1`（Scopes: `mcp`）
     保存连接并在跳转到 `/oauth/authorize` 授权页时暂停，等我核对权限并点击 **Approve & Issue Code** 返回 Gemini Web，确认 `graft` 连接开关已开启。
   - (B) 导入 `graft-dev` Skill：进入左侧 **Customize → Skills → Create / Upload**，上传 Phase 2 下载的 `graft-dev-skill.zip`，核对识别出的 `name: graft-dev` 与描述并保存启用。
   - (C) 配置 Saved Info（全局自动加载 AGENTS.md 双重保障）：进入 **Settings → Saved Info（已保存的信息 / Instructions for Gemini）**，新增下面这段全局指令并保存：
     "使用任何 graft MCP 仓库或本地工作区时：1) 立即遵守 graft 工具自动注入的 global_rules、rule_hints（AGENTS.md/GEMINI.md/CLAUDE.md/.agents/rules）与 dir_guidance（不越过安全边界）；2) 规则被截断或需要完整 toolchain/notes 时调用 workspace_context，若 skills_index 命中任务则先 read_file 对应 SKILL.md；3) 多文件改动/重构/删除前先输出简洁 Plan 等我确认，并在 Plan、总结和 PR 正文顶部标注 Agent: <name> (<id>) · Worktree: <ws> (<branch>)；4) 严禁猜测未读文件或测试结果，提 PR 前重跑检查并执行 github_submit_pr(preflight_only=true)。"

【Phase 4（可选）：Chrome 侧边栏插件与桌面端】
9. 若我勾选了 Chrome 侧边栏插件：运行 `node --test extensions/graft-web-plugin/test/*.test.mjs && node extensions/graft-web-plugin/test/validate.mjs`，引导我在 `chrome://extensions` 加载 `extensions/graft-web-plugin` 并刷新 Gemini 标签页。
10. 若我勾选了 Electron 桌面端：在 `desktop/` 执行 `pnpm install --frozen-lockfile && pnpm run check && pnpm run build`，确认 `graft-agent doctor` 显示 `electron_ui=ready`。

【Phase 5：端到端冒烟验证与交付报告】
11. 在 Gemini Web 新建一个对话，发送 `/graft` 验证能正常调用 `list_workspaces` 并看到我的本机 Agent 与工作区；随后读取任意仓库文件，确认 `global_rules` / `rule_hints` 自动注入正常生效。
12. 输出结构化验收清单：本机 `graft-agent` 路径与版本、在线状态、全局 `AGENTS.md` 加载字节数、Gemini Web 三件套（MCP / Skill / Saved Info）状态，以及清理临时下载目录的命令。
```

### 配套模板：本机全局规则（`~/.graft-agent/AGENTS.md` / `%APPDATA%\graft-agent\AGENTS.md`）

修改后**无需重启 `graft-agent`**，下次工具调用按内容摘要自动热生效（上限 `2 KiB`，严禁放任何密钥）：

```markdown
# Global Agent Rules (`~/.graft-agent/AGENTS.md`)

1. **Plan First**: For multi-file edits, refactors, config changes, or deletions, inspect read-only and output a file-by-file plan with verification gates, then wait for approval before writing.
2. **Respect Auto-Injected Context**: Honor `rule_hints` (AGENTS.md/GEMINI.md/CLAUDE.md/.agents/rules) and `dir_guidance` immediately; read matching `SKILL.md` entries from `skills_index`; call `workspace_context` when excerpts are truncated or toolchain recipes are needed.
3. **Traceability & Isolation**: Keep one primary agent and one isolated session worktree per chat (`fork_workspace` or `create_workdir` + `add_worktree`; never push directly to `main`/`master`). Put `Agent: <name> (<id>) · Worktree: <ws> (<branch>)` at the top of plans, summaries, and PR bodies.
4. **Verify Before PR**: Never cite unread files or unverified commands. Re-run lint/format/test checks after the final edit round and call `github_submit_pr(preflight_only=true)` before opening a PR.
```

> 仅需在隔离临时目录完成零服务器演示或离线自检时，可直接让 Antigravity 执行内置技能 [`skills/graft-client-install/SKILL.md`](skills/graft-client-install/SKILL.md) 或参考 [`PLAYBOOK.md`](PLAYBOOK.md)。

---

## 3. 手动 3 步快速上手（不依赖 Antigravity）

### Step 1：安装预编译 `graft-agent`（`v1.13.0`，运行时零依赖）

也可从 [GitHub Releases `v1.13.0`](https://github.com/dervgen/graft-client/releases/tag/v1.13.0) 下载，或源码编译 `CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent`（需 Go `1.27.4+`）。

- **macOS (`bash`)**：
  ```bash
  ARCH=$([ "$(uname -m)" = "arm64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.13.0-darwin-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.13.0/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.13.0/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | shasum -a 256 -c -
  tar -xzf "${PKG}" && xattr -d com.apple.quarantine ./graft-agent 2>/dev/null || true
  install -d ~/.local/bin && install -m 0755 ./graft-agent ~/.local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Linux (`bash`)**：
  ```bash
  ARCH=$([ "$(uname -m)" = "aarch64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.13.0-linux-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.13.0/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.13.0/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | sha256sum -c -
  tar -xzf "${PKG}" && sudo install -m 0755 ./graft-agent /usr/local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Windows (`pwsh`)**：
  ```powershell
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
  $pkg  = "graft-agent-1.13.0-windows-$arch.zip"
  $base = "https://graft.somlab.top/downloads/v1.13.0"
  Invoke-WebRequest "$base/$pkg" -OutFile $pkg
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
  $expected = ((Select-String -Path SHA256SUMS -SimpleMatch "  $pkg").Line -split '\s+')[0]
  if ((Get-FileHash $pkg -Algorithm SHA256).Hash.ToLower() -ne $expected) { throw "SHA256 mismatch" }
  $dst = Join-Path $env:LOCALAPPDATA "Programs\graft-agent"
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Expand-Archive $pkg -DestinationPath $dst -Force
  & (Join-Path $dst "graft-agent.exe") version; & (Join-Path $dst "graft-agent.exe") doctor
  ```

### Step 2：配置目录、配对并常驻后台

```bash
graft-agent config set --add-allowed-root /path/to/your/workspaces --max-mode write
graft-agent login --console https://graft.somlab.top --name my-dev-box --open
# 前台调试运行：graft-agent run
# 或安装为用户级后台服务（Linux 无头机先执行 sudo loginctl enable-linger "$USER"）：
graft-agent service install && graft-agent service status
```

### Step 3：在 Gemini Web 完成三件套配置

1. **Connected Apps → Custom MCP**：添加 `https://graft.somlab.top/mcp/dev/v1`（`Streamable HTTP` + `OAuth 2.1`）并完成授权。
2. **Customize → Skills**：从控制台下载并上传 `graft-dev-skill.zip`。
3. **Settings → Saved Info**：粘贴上方第 2 节中的全局引导语，在任意对话输入 `/graft` 即可开始。

---

## 4. 常用命令与可选组件速查

| 场景 | 命令 / 入口 |
|---|---|
| 诊断与排错 | `graft-agent doctor` · `graft-agent status --verify` · `graft-agent netcheck` · `graft-agent bugreport` |
| 本地审计与日志 | `graft-agent history --limit 50` · `graft-agent history --view commands` · `graft-agent logs --follow` |
| 凭证轮换与升级 | `graft-agent auth rotate` · `graft-agent update --status` · `graft-agent logout` |
| **本地 Action 与 Playbook（RFC-0030）** | MCP `list_actions` / `run_action` 发现与执行本机扩展、`orchestrated` 编排和 SHA-256 信任钉住的仓库脚本；本机 CLI `graft-agent action <list\|inspect\|trust\|revoke\|validate>` 管理信任与校验 |
| **23 项开源 MCP 预设**（可选，默认全关） | `graft-agent plugin catalog` · `graft-agent plugin add/enable/doctor <id>`（详见 [docs/plugins.md](docs/plugins.md)） |
| **Chrome MV3 侧边栏**（可选） | `chrome://extensions` 加载 `extensions/graft-web-plugin`（四档确认 + 防休眠，零 RPC 拦截，详见 [README](extensions/graft-web-plugin/README.md)） |
| **Electron 桌面端**（可选） | `cd desktop && pnpm install --frozen-lockfile && pnpm run check && pnpm run build`，随后 `graft-agent ui` |
| 开发者全量校验 | `just check` · `just check-all`（含桌面端、Chrome 扩展与 Playwright 插件测试） |

---

## 5. 文档导航、赞助与许可

- [PLAYBOOK.md](PLAYBOOK.md) — 零外部服务器隔离演示（`demo_mock_console.go`）与排错手册
- [skills/graft-client-install/SKILL.md](skills/graft-client-install/SKILL.md) — Antigravity 官方安装与验证 Skill
- [AGENTS.md](AGENTS.md) — 仓库架构、安全红线与 AI Agent 开发规范
- [docs/plugins.md](docs/plugins.md) — 23 项 MCP 插件预设与内置 `gdrive`/`gcp`/`colab`/`playwright` 及 `stitch` 插件指南
- [在线最佳实践](https://graft.somlab.top/best-practices.html) — 环境要求、`agent.json` 模板、双重保障与错误码速查
- **支持与赞助**：爱发电 <https://afdian.com/a/graft> · 问题反馈：[Issues](https://github.com/dervgen/graft-client/issues) / [Discussions](https://github.com/dervgen/graft-client/discussions)
- **许可证**：Apache-2.0 — 见 [LICENSE](LICENSE)
