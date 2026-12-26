# graft-client

**`graft` 开源客户端套件（Apache-2.0）** — 将你的本地开发机（Windows / macOS / Linux）通过**仅出站 HTTPS 隧道**安全接入 **Gemini Web / `graft-console`**，让远端 AI 助手在你的严格权限边界内完成代码审查、定点编辑、沙箱测试、GitHub/GitLab PR 协作、SSH/Colab 远端跑测以及本地 MCP 插件调用，同时让**源码、凭证、操作记录与运行日志 100% 留存本机**。

> - **用 Antigravity 直接安装**：已内置技能 [skills/graft-client-install/SKILL.md](skills/graft-client-install/SKILL.md)（见下方 [§3.1 使用 Antigravity 直接完成安装](#31-使用-antigravity-直接完成安装推荐)）。
> - **完整端到端演示手册**：请参阅 [PLAYBOOK.md](PLAYBOOK.md)。
> - **贡献与 AI Agent 开发规范**：请参阅 [AGENTS.md](AGENTS.md)。

---

## 1. 产品介绍

### 为什么需要 `graft-client`？

在传统远程 AI 编码方案中，开发者往往需要把代码仓库上传到云端 VM、开放入站 SSH 端口，或者把 GitHub PAT / 私有密钥托管到第三方控制面。`graft-client` 采用**控制面与执行面分离**的 Open-Core 架构（搭配托管控制面 `graft-server` — [`graft.somlab.top`](https://graft.somlab.top/) 与零依赖公共库 [`graft-common`](https://github.com/dervgen/graft-common)）：

- **零入站端口**：`graft-agent` 仅主动出站连接 `graft-console`（HTTPS `SSE + POST`），无需公网 IP、端口映射或内网穿透。
- **核心安全数据 100% 本地化**：目录白名单、`allowed_roots`、资源上限、GitHub/GitLab PAT（AES-256-GCM 加密）、SSH 私钥、源码、**SQLite WAL 审计库 (`agent.db`)** 与 **运行日志 (`agent.log`)** 均只保存在本机，永不上传控制面。
- **CLI 核心独立可用**：零 CGO、零 Node/Electron 运行时依赖的单二进制 `graft-agent`，开箱完成配对、隧道、配置、审计与日志查询；Electron 桌面端、Chrome 侧边栏与 MCP 插件全部**按需选装**。
- **全工具与插件生态**：支持 **51 项核心开发工具**（含 `fork_workspace`、RFC-0026 多仓工作目录 5 工具、`git_manage`、`package_publish`、`dev_env`、GitHub 14 工具、`init_workspace_env`、SSH/Colab 远端跑测、Repo Fleet 与跨仓审查账本），并通过 `plugins/catalog.json` 集成 **22 项开源 MCP 预设**（含内置零依赖 Go 敏感云插件 `gdrive` / `gcp` / `colab`、内置 `playwright`，以及 Notion、Linear、Jira/Confluence、Obsidian、ForgeKit、Blender、Unity、Unreal、Godot、Houdini、ComfyUI、Figma、Meshy、Tripo、Chrome DevTools、Context7、PostgreSQL、SQLite），全部默认关闭、风险档位只允许单调收紧，支持在 `/mcp/v1` 通过 `plugin_manage` 零重启热安装/启停/卸载（详见 [docs/plugins.md](docs/plugins.md)）。

### 架构总览

```mermaid
flowchart LR
  Web["Gemini Web / MCP 客户端"]
  Console["graft-server (graft-console)\n控制面 · OAuth 2.1 · AgentHub"]
  subgraph Local["开发者本机 (100% 核心安全数据留存本地)"]
    CLI["cmd/graft-agent (CLI, 必需)\n零 CGO · 仅出站 HTTPS"]
    Store[("agent.json · agent.token\ngit-hosts.enc\nlogs/agent.db (SQLite WAL)\nlogs/agent.log")]
    UIAPI["graft-agent ui-api\n127.0.0.1:0 + stdin Bearer"]
    Desktop["desktop/ (Electron, 可选)\nZero-Tecton · CSP connect-src 'none'"]
    Plugins["plugins/ (MCP, 可选)\nstdio · app_bridge · streamable_http"]
  end
  Ext["extensions/graft-web-plugin (可选)\nChrome MV3 Side Panel"]

  Web -- "Streamable HTTP (/mcp)" --> Console
  CLI -- "仅出站 HTTPS (SSE + POST)\nX-Graft-Protocol: 2026-12-21" --> Console
  CLI -- "双侧脱敏读写" --> Store
  CLI -- "按需拉起" --> Plugins
  UIAPI -- "脱敏读写" --> Store
  Desktop -- "IPC + 回环 Bearer" --> UIAPI
  Ext -. "本地弹窗确认 (零 RPC 拦截)" .-> Web
```

### 组件矩阵

| 组件 | 必需？ | 依赖 | 说明 |
|---|:---:|---|---|
| **`cmd/graft-agent/`（CLI）** | **必需** | Go `1.27.4+`（仅编译期）；**运行时零依赖** | 跨平台执行器（`linux`/`darwin`/`windows` × `amd64`/`arm64`，零 CGO、内嵌 SQLite WAL `modernc.org/sqlite`、纯 Go `pion/webrtc/v4` 直连查看器，支持查询与本人手动清理）。提供单进程守护 `daemon`、OS 用户服务 `service`、无头 `--auth-key-file`/`--ephemeral` 接入、`auth rotate`、`netcheck`/`bugreport`、`update`、配置、审计与日志查看。 |
| **`desktop/`（Electron 桌面端）** | 可选 | Node `22+`、`pnpm 10+` | 零 Tecton 本地管理界面（强制 `contextIsolation` + `sandbox` + CSP `connect-src 'none'`），内置 **Account & Tunnel Session** 卡片（Device Code 浏览器配对/重配、`gkey1_*` 无头接入、独立隧道连接/断开、Token 轮换与二次确认登出），优先接管运行中 `graft-agent daemon`（支持 loopback/Unix Socket `/watch` SSE、暂停/恢复、登出停隧道与重配热重启、热重载、10 项健康警告横幅与 `EffectAsk` 审批弹窗；退出时不关闭外部 daemon），无守护时自动回退拉起 `ui-api`。 |
| **`extensions/graft-web-plugin/`（Chrome MV3）** | 可选 | Chrome `114+` | 零构建伴生 Side Panel，提供 `Review`/`Ask`/`Auto`/`Turbo` 四档弹窗确认与中英双语时间线（零 RPC/`fetch`/`XHR` 拦截）。 |
| **`plugins/playwright/` & `plugins/catalog.json`** | 可选 | 零依赖（`gdrive`/`gcp`/`colab` 内置）或 Node / `uvx` / Python（按需） | 内置零依赖 Go 敏感云插件（`gdrive`/`gcp`/`colab`）、独立 Playwright stdio 插件（`bundled`，ARIA 快照、≤ 2 MiB 截图、永久硬拦截 Gemini 与云元数据地址）及 18 项社区预设（共 22 项），默认全关。 |
| **`protocol/`** | 内置 | Go stdlib | 开放线协议契约（`contract.json`、`tools.json`、`plugin_tools.go`），与 `graft-server` 保持同步。 |
| **`skills/graft-client-install/`** | 内置 | Antigravity | 供 Antigravity 直接执行跨平台安装、自检、隔离演示与配对的官方 Skill。 |
| **`scripts/demo_mock_console.go`** | 内置 | Go stdlib | 仅绑定 `127.0.0.1` 的模拟 `graft-console`，零外部服务器完成端到端安装与演示。 |

### 本地文件与数据边界

CLI 与可选 Electron 共享同一份本地目录（**100% 留存本机，永不上传控制面**）：

| 文件 | 职责 | 权限 / 安全 |
|---|---|---|
| `<ConfigDir>/agent.json` | 控制台 URL、资源上限、`allowed_roots`、日志轮转与保留策略 | `0600` 原子写入 |
| `<ConfigDir>/agent.token` | `gagt1_*` 设备令牌（支持 `auth rotate` `.next` 原子验证切换与 24h 双令牌宽限） | `0600` 原子写入 |
| `<DataDir>/state/daemon.json` | 运行中 `graft-agent daemon` 的 PID / Socket / loopback 发现信息（停机自动清理） | `0600` 原子写入 |
| `<DataDir>/state/policy.json` | 控制面下发/拉取的最新权威策略快照（按 `policy_revision` 单调收敛） | `0600` 原子写入 |
| `<DataDir>/state/sealing.key` | 本机 X25519 私钥（用于解密带外录入的 GitHub/GitLab/SSH/Colab 密封信封，仅上报公钥 `sealing_pubkey`） | `0600` 原子写入 |
| `<DataDir>/state/git-hosts.enc` (+ `.key`) | 本地 GitHub / GitLab PAT（`localGitHubBridge` + `localGitLabBridge` API v4 桥接，均受 `repo_allowlist` 限制） | AES-256-GCM，`0600` |
| `<DataDir>/logs/agent.db` | 本地 SQLite (WAL) 结构化审计库（`sessions`、`operations`、`command_runs`、`file_accesses`、`pull_requests`；`secure_delete(ON)`，启动幂等回填旧 `operations.jsonl`） | `0600`（含 `-wal`/`-shm`），按 `retention_days` 自动清理 |
| `<DataDir>/logs/operations.jsonl` | 兼容保留的旧版 JSONL 操作记录（自动导入 `agent.db`） | `0600` |
| `<DataDir>/logs/agent.log` | 结构化运行日志（JSONL，stdout 与落盘双侧脱敏） | `0600`，按 `retention_days` / `max_file_mb` 保留 |

> 默认路径：Windows 配置 `%APPDATA%\graft-agent` / 数据 `%LOCALAPPDATA%\graft-agent`；macOS & Linux 配置 `~/.graft-agent`（或 `$XDG_CONFIG_HOME/graft-agent`）/ 数据 `<ConfigDir>/data`。

---

## 2. 服务策略（按 Agent 数量计费，MCP 会话与请求并发暂不设限）

控制面（`graft-console`）按**在线/已配对 Agent 数**与**插件数**管理套餐配额，不限制本机审计库与日志留存；传输层 `Mcp-Session-Id`（`max_sessions`）与在途工具请求并发（`max_concurrent_calls`）默认均设为 **`0`（不限）**，仅保留内部防滥用护栏：

| 套餐 | 最大 Agent 数（已配对 / 在线） | 传输 `Mcp-Session-Id`（`max_sessions`） | 在途 MCP 请求并发（`max_concurrent_calls`） | 月费 | 有效期 | 调用量限制 | 备注 |
|---|---|---|---|---|---|---|---|
| **Free** | **1** / **1** | **不限**（`0`） | **暂不设限**（`0`） | $0 | **可用 7 天**（自首次激活/建号起算） | **不限量**（`0`） | 体验完整本地执行与日志留存 |
| **Starter** | **2** / **2** | **不限**（`0`） | **暂不设限**（`0`） | $4.9 | 按订阅周期续费 | **不限量**（`0`） | 适合双机协作 |
| **Pro** | **5** / **5** | **不限**（`0`） | **暂不设限**（`0`） | $9.9 | 按订阅周期续费 | **不限量**（`0`） | 适合多机协作（笔记本 / 台式机 / 云开发机） |
| **Ultra**（隐藏 / 未来不限） | **不限量**（`0`） | **不限**（`0`） | **暂不设限**（`0`） | 按内部方案 | 按订阅周期续费 | **不限量**（`0`） | 团队/重度多机不限 Agent（`hidden: true`） |

> 说明：`max_sessions` 统计的是传输层 `Mcp-Session-Id`（非 Gemini Web 并发聊天数，也非在途请求并发数），仅保留实例级安全护栏（256/人、2048/实例、3m 活跃窗口、6h 空闲回收、48h 最长生命周期）；`list_sessions(status="active"|"idle"|"all")` / `close_session` 及控制台（`/console/app` 与 `?tab=sessions`）仍可用于随时查看与手动清理会话。

---

## 3. 安装方法

### 环境前置要求

- **使用预编译二进制（推荐）**：运行时**零依赖**（零 CGO、无需 Go/Node/Python）；推荐安装 `git`（worktree / PR 工具），可选 `rg`（加速检索）与 Linux `bwrap`（启用内核级断网沙箱 `linux_bwrap`）。
- **从源码编译 / 可选组件**：`Go 1.27.4+`（仅编译 `graft-agent`）、`Node.js 22+` 与 `pnpm 10+`（仅 Electron 桌面端）、`Chrome 114+`（仅侧边栏插件）。

### 3.0 预编译二进制直接安装（推荐，`v1.12.0`）

完整中英双语安装说明见 [`https://graft.somlab.top/install.html`](https://graft.somlab.top/install.html)；以下均从 `https://graft.somlab.top/downloads/v1.12.0/` 拉取并校验 `SHA256SUMS`（所有 `v1.12.0` 二进制已内置 Ed25519 发布公钥 `445c82390dd8ee09dc41bd394fca54442c022654d6067935af26c7b33bee3ed7`）：

- **macOS（自动识别 Apple Silicon `arm64` / Intel `amd64`）**：
  ```bash
  ARCH=$([ "$(uname -m)" = "arm64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.12.0-darwin-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.12.0/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.12.0/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | shasum -a 256 -c -
  tar -xzf "${PKG}"
  xattr -d com.apple.quarantine ./graft-agent 2>/dev/null || true
  install -d ~/.local/bin && install -m 0755 ./graft-agent ~/.local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Linux（自动识别 `amd64` / `arm64`）**：
  ```bash
  ARCH=$([ "$(uname -m)" = "aarch64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.12.0-linux-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.12.0/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.12.0/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | sha256sum -c -
  tar -xzf "${PKG}"
  sudo install -m 0755 ./graft-agent /usr/local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Windows（`pwsh`，自动识别 `amd64` / `ARM64`）**：
  ```powershell
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
  $pkg  = "graft-agent-1.12.0-windows-$arch.zip"
  $base = "https://graft.somlab.top/downloads/v1.12.0"
  Invoke-WebRequest "$base/$pkg" -OutFile $pkg
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
  $expected = ((Select-String -Path SHA256SUMS -SimpleMatch "  $pkg").Line -split '\s+')[0]
  if ((Get-FileHash $pkg -Algorithm SHA256).Hash.ToLower() -ne $expected) { throw "SHA256 mismatch" }
  $dst = Join-Path $env:LOCALAPPDATA "Programs\graft-agent"
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Expand-Archive $pkg -DestinationPath $dst -Force
  & (Join-Path $dst "graft-agent.exe") version
  & (Join-Path $dst "graft-agent.exe") doctor
  ```

> 也可以直接从公开的 [GitHub Releases `v1.12.0`](https://github.com/dervgen/graft-client/releases/tag/v1.12.0) 下载；发行版 `daemon` / `service` 默认开启签名自动升级（默认每 6 小时检查 `https://graft.somlab.top/downloads/channels/stable/manifest.json`，空闲排空后切换并在崩溃时自动回滚；可通过 `graft-agent config set --auto-update notify|off` 或 `GRAFT_AUTO_UPDATE=off` 退出）。问题反馈与交流请使用本仓库的 [Issues](https://github.com/dervgen/graft-client/issues) 与 [Discussions](https://github.com/dervgen/graft-client/discussions)。

### 3.1 使用 Antigravity 直接完成安装（推荐）

仓库在 [`skills/graft-client-install/SKILL.md`](skills/graft-client-install/SKILL.md) 提供了专为 **Antigravity** 设计的安装技能，自动完成环境探测、跨平台零 CGO 编译、`doctor` / 单测校验、隔离临时目录端到端演示，并按需安装 Electron / Chrome 插件 / MCP 预设或配对真实 `graft-server`（详见 [skills/README.md](skills/README.md)）。

**方式 1：复制安装为 Antigravity 复用 Skill**

- **Windows (`pwsh`)**：
  ```powershell
  $dst = Join-Path $HOME ".agents\skills\graft-client-install"
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Copy-Item -Force .\skills\graft-client-install\SKILL.md $dst\SKILL.md
  ```
- **macOS / Linux (`bash`)**：
  ```bash
  mkdir -p ~/.agents/skills/graft-client-install
  cp ./skills/graft-client-install/SKILL.md ~/.agents/skills/graft-client-install/SKILL.md
  ```

然后在 Antigravity 对话中发送：

```text
请使用 graft-client-install 技能帮我安装并验证 graft-client（默认先安装 CLI-only 并跑通隔离本地演示；不要修改我的现有 ~/.graft-agent 配置）。
```

**方式 2：免复制直接引用**

在已打开 `graft-client` 仓库的 Antigravity 对话中直接发送：

```text
请阅读并严格遵循 skills/graft-client-install/SKILL.md，在当前机器完成 graft-client 安装、自检和隔离端到端演示；如果需要配对我的 graft-server，请先向我确认控制台 URL。
```

### 3.2 手动安装：仅 CLI 模式（零 Node / 零 Electron）

- **macOS / Linux (`bash`)**：
  ```bash
  git clone https://github.com/dervgen/graft-client.git
  cd graft-client
  mkdir -p ./bin
  CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent
  ./bin/graft-agent version
  ./bin/graft-agent doctor

  # （可选）安装到用户 PATH
  install -d ~/.local/bin && install -m 0755 ./bin/graft-agent ~/.local/bin/graft-agent
  ```
- **Windows (`pwsh`)**：
  ```powershell
  git clone https://github.com/dervgen/graft-client.git
  cd graft-client
  New-Item -ItemType Directory -Force -Path .\bin | Out-Null
  $env:CGO_ENABLED = "0"
  go build -trimpath -o .\bin\graft-agent.exe .\cmd\graft-agent
  .\bin\graft-agent.exe version
  .\bin\graft-agent.exe doctor
  ```

### 3.3 手动安装：可选 Electron 桌面端

```bash
cd desktop
pnpm install --frozen-lockfile
# pnpm v10 若跳过 install script 且缺少 electron 二进制，可执行：node node_modules/electron/install.js
pnpm run typecheck
pnpm run check   # 零 Tecton 与 Electron 安全守门
pnpm run build   # 构建 Renderer (Vite) + Electron Main/Preload
cd ..

# 通过 CLI 启动桌面端（自动注入 GRAFT_AGENT_BIN 与 GRAFT_AGENT_CONFIG）
./bin/graft-agent ui
```

> 若未安装 Electron，`graft-agent ui` 会友好提示当前 CLI-only 模式可完全独立运行。

### 3.4 手动安装：可选 Chrome 侧边栏插件与 MCP 插件预设

- **Chrome MV3 Side Panel (`extensions/graft-web-plugin/`)**：
  打开 `chrome://extensions` → 开启 **开发者模式** → **加载已解压的扩展程序** → 选择 `extensions/graft-web-plugin`，随后刷新 Gemini Web 标签页（详见 [extensions/graft-web-plugin/README.md](extensions/graft-web-plugin/README.md)）。
- **MCP 插件预设 (`plugins/catalog.json`)**：
  ```bash
  ./bin/graft-agent plugin catalog
  # 以内置 Playwright stdio 插件为例（详情见 plugins/playwright/README.md）：
  cd plugins/playwright && npm install playwright && npx playwright install chromium && npm test && cd ../..
  ./bin/graft-agent plugin add playwright
  ./bin/graft-agent plugin enable playwright
  ./bin/graft-agent plugin doctor playwright
  ```
  > Windows 注意：请直接指向 `node.exe` / `python.exe` / `uvx.exe` 与脚本入口，避免 `.cmd` / `.bat` / `.ps1` shim。

### 3.5 快速配对、后台常驻与日常运维

```bash
# 纯 CLI 配置允许目录、资源上限与日志策略
graft-agent config set \
  --add-allowed-root /path/to/your/workspaces \
  --max-mode read \
  --max-memory-mb 4096 \
  --log-level info \
  --log-retention-days 3 \
  --log-payload-mode preview
graft-agent config show

# 与真实 graft-server 配对（在网页 /console/pair 输入终端显示的 XXXX-XXXX）
graft-agent login --console https://graft.somlab.top --name my-laptop
# 无头服务器/可信主机如需 exec 且无 bwrap：追加 --max-mode exec --allow-unsandboxed-exec
# 预授权密钥免交互配对：追加 --auth-key-file /path/to/gkey1-file（可选 --ephemeral）

# 前台调试运行
graft-agent run

# 或注册为原生用户级后台服务（Linux systemd / macOS launchd / Windows 任务计划程序）
# 默认不自动启动（auto_start=false）；如需登录自启：
#   graft-agent config set --auto-start=true
#   （或直接执行下方 service install，会同步将默认服务状态写入 agent.json）
# Linux 无头服务器先执行：sudo loginctl enable-linger "$USER"
graft-agent service install --print-only
graft-agent service install
graft-agent service status

# 查看状态、网络连通性、SQLite 审计记录与日志（无需 Electron）
graft-agent status --verify
graft-agent netcheck
graft-agent history --limit 50
graft-agent history --view commands --json
graft-agent logs --lines 100 --level info
graft-agent logs --follow

# 轮换设备令牌（24h 双令牌宽限） / 检查或管理自动升级（默认开启） / 卸载
graft-agent auth rotate
graft-agent update --status
graft-agent update --check
# 如需改为仅提醒或关闭：graft-agent config set --auto-update notify|off
graft-agent service uninstall && graft-agent logout
```

> 没有远端服务器时，可使用 `scripts/demo_mock_console.go` 在本机完成零依赖端到端演示，详见 [PLAYBOOK.md](PLAYBOOK.md)。

---

## 4. CLI 命令速查

| 命令 | 说明 |
|---|---|
| `login` / `pair [--open] [--token-stdin] [--auth-key-file <p>] [--ephemeral]` | 通过 Device Code（`XXXX-XXXX`，可选 `--open` 自动开浏览器）、预授权密钥或 stdin 令牌（切换控制台 URL 时自动清空旧 `agent_id`）与 `graft-console` 配对 |
| `logout` | 吊销远端令牌、删除本地 `agent.token` 并清空 `agent_id` |
| `run [--log-level <lvl>]` | 启动出站 SSE + POST 隧道（遇到 `401`/`403 account_disabled`/`402 plan_limit_exceeded` 快速退出并提示重登） |
| `daemon [--socket <path>] [--listen 127.0.0.1:0]` | 单进程守护模式（Unix Socket / Named Pipe LocalAPI、`/watch` SSE；遇到致命认证/配额错误记录 `last_error` 并保留 LocalAPI 供重配热重启） |
| `service <install\|uninstall\|status\|start\|stop> [--print-only] [--no-start] [--name <name>] [--json]` | 安装、启停、查看或卸载原生用户级后台服务（Linux `systemd` / macOS `launchd` / Windows `schtasks`；Linux 无头服务器需 `loginctl enable-linger`） |
| `auth rotate [--config <path>]` | 轮换设备令牌（`.next` 验证切换 + 24h 双令牌宽限） |
| `status [--json] [--verify]` | 查看配对状态、沙箱档位、本地操作记录/日志条数与路径（`--verify` 可选校验远端令牌有效性） |
| `doctor` | 检查 OS、`git`、`rg`、`bwrap`、沙箱档位、日志目录与可选 Electron 状态 |
| `netcheck [--console <url>] [--json]` | 探测控制面可达性、协议版本与延迟 |
| `bugreport [--out <path>] [--no-netcheck]` | 生成严格脱敏的诊断报告包（`0600`） |
| `update [--manifest-url <url>] [--track stable\|canary] [--check] [--status] [--now] [--rollback] [--auto-update apply\|notify\|off] [--json]` | 校验 Ed25519 签名清单与 SHA-256 并原子自更新（默认开启 `apply`，支持空闲排空、两阶段健康确认与自动回滚） |
| `config <show\|set>` | 纯 CLI 查看/修改控制台 URL、内存/磁盘上限、`allowed_roots` 与日志策略 |
| `history [--view ops\|sessions\|commands\|files\|prs] [--limit N] [--tool T] [--status S] [--session ID] [--workspace WS] [--repo R] [--path P] [--kind K] [--q Q] [--json] [--clear]` | 按视图查询、筛选或清空本地 SQLite 审计库（`agent.db`） |
| `logs [--lines N] [--level L] [--q Q] [--follow] [--json] [--clear]` | 查询、实时跟踪或清空本地 `agent.log` |
| `plugin <catalog\|list\|add\|enable\|disable\|remove\|doctor>` | 浏览并管理 `stdio` / `app_bridge` / `streamable_http` MCP 插件预设（默认全关） |
| `plugin-serve <gdrive\|gcp\|colab>` | 运行内置零依赖 Go MCP stdio 敏感云插件服务端（由 `PluginHost` 自动拉起） |
| `ui [--desktop-dir <dir>]` | 启动可选 Electron 桌面端（缺失时提示 CLI 独立可用） |
| `ui-api --listen 127.0.0.1:0 --token-stdin` | 启动仅回环 + Bearer 鉴权的本地 HTTP API（供 Electron 调用） |
| `version` | 打印版本与平台信息 |

---

## 5. 安全保证

1. **仅出站连接**：`graft-agent` 仅主动出站连接 HTTPS/443（回环地址允许 HTTP）。本地 `ui-api` 强制绑定 `127.0.0.1`/`localhost` 并校验 `>= 16` 字节一次性 Bearer 令牌。
2. **核心安全数据 100% 本地化**：资源上限、`allowed_roots`、GitHub/GitLab PAT（`git-hosts.enc`）、SSH 私钥、源码、**操作记录（`agent.db`）与日志（`agent.log`）**均仅保存在本机。
3. **落盘前双侧脱敏**：所有操作参数预览、argv、结果预览与结构化日志在写入磁盘及镜像 stdout 前均经过 `github.com/dervgen/graft-common/telemetry.Redactor` 与敏感键名过滤。
4. **加固零 Tecton Electron**：`desktop/` 强制 `contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`、CSP `connect-src 'none'`，禁止 `dangerouslySetInnerHTML`。
5. **诚实沙箱档位与完整宿主桥接**：`internal/agent/bridges.go` 的全部 7 项宿主桥接（Forker / GitHub / InitEnv / RemoteRunner / FleetStore / FleetSync / Reviews）均已接线；`DetectDefaultSandboxTier` 仅在 Linux 且检测到 `bwrap` 时上报 `linux_bwrap`，其余平台如实上报 `unsandboxed_trusted`（待原生 Seatbelt/JobObject runner 接入后再启用对应档位）。
6. **零 RPC 拦截**：`extensions/graft-web-plugin` 严禁拦截 `fetch`/`XHR` 或读取 Gemini Web Cookie/CDP/WebChannel。
7. **插件最小权限与 SSRF 护栏**：MCP 插件默认关闭，工具风险档位与 `tool_tier_overrides` 只允许单调收紧；`env` 禁止覆盖系统/加载器/`GRAFT_*`/云与 Git 令牌，`secret_env` / `secret_header_env` 仅引用宿主环境变量名并自动脱敏；`streamable_http` 远端强制 HTTPS、拦截元数据 IP 与 `gemini.google.com` 等域名且限制同源重定向。
8. **可选远程配置与诚实热重载（默认关闭，RFC-0017 / RFC-0028）**：`agent.json` 中 `capabilities.allow_remote_config` 默认为 `false`；`remote_config_max_auto_tier` 缺省时遵循控制面用户姿态（`ux_first` 允许带告警自动应用 Tier 2 并在持久化时剥离明文密钥，`security_first` 需提案审批），本地显式设为 `0`（全人工）或 `1`（仅单调收紧自动生效）时本地硬锁定优先于云端 `AutoApproveTier2`，Tier 3 硬锁定字段由执行端永久拦截。`sealing.key`（X25519）仅上报公钥，带外推送的 GitHub/GitLab/SSH/Colab 凭据在内存解密后落盘本地加密库（`localGitLabBridge` 已挂载 `RuntimeBridges.GitLab`）。`EnforcementMap` 诚实区分 `systemd_run_cgroup_v2_or_advisory` / `advisory` / `bwrap_tmpfs` / `post_command_check` / `enforced`；`daemon` 支持热重载 `permissions`、`max_mode`、`max_memory_mb`、`max_disk_gb`、`command_profiles`、`allowed_commands` 与 `custom_commands`，而 `max_exec_concurrency` 与 `tmpfs_mb` 需重启生效。
9. **WebRTC 零观测查看与手动清理（`graft-tasks-v1`，`allow_remote_view` 默认 `true`）**：个人门户「会话记录」通过端到端加密的 WebRTC DataChannel 直连本机 `agent.db` / `agent.log`（支持查询、实时订阅以及本人主动触发的 `clear_operations` / `clear_logs`；禁止执行命令、读源文件或改配置）。`hostname` 与零 CGO 资源指标（Agent 进程堆内存、Goroutines、可用磁盘、CPU 核数、并发任务与沙箱上限，非宿主整机 OS CPU/RAM 百分比）**仅**经 DataChannel 发送至浏览器，不经控制面落盘；`agent.json` 设为 `"allow_remote_view": false` 可热关闭并拒绝新连接，每次查看均写入本地 `remote_view_start` / `remote_view_end` 审计条目；本地或经 WebRTC 清理记录时立即推送 `records_cleared` 通知查看端清空内存。

---

## 6. 验证命令

```bash
# 统一质量门禁（fmt-check / vet / golangci-lint / test-race / build-all / hygiene）
just check

# 按模块执行（桌面端、Chrome 扩展、Playwright 插件）
just desktop-check
just ext-check
just playwright-test

# 或直接运行底层命令
go test -count=1 ./protocol/... ./internal/agent/...
node desktop/test/check-no-tecton.mjs
node --test extensions/graft-web-plugin/test/*.test.mjs
bash scripts/check-oss-hygiene.sh
```

## 7. 文档导航

- [skills/graft-client-install/SKILL.md](skills/graft-client-install/SKILL.md) — Antigravity 一键安装与验证 Skill
- [PLAYBOOK.md](PLAYBOOK.md) — 隔离本地端到端演示与排错 Playbook
- [AGENTS.md](AGENTS.md) — 仓库架构与 AI Agent 开发规范
- [desktop/README.md](desktop/README.md) — 可选 Electron 桌面端说明
- [extensions/graft-web-plugin/README.md](extensions/graft-web-plugin/README.md) — 可选 Chrome MV3 侧边栏说明
- [docs/plugins.md](docs/plugins.md) — 插件体系架构、内置敏感云插件（`gdrive`/`gcp`/`colab`）与开发指南
- [plugins/playwright/README.md](plugins/playwright/README.md) — 可选 Playwright stdio 插件说明

## 支持与赞助

- 爱发电官方主页：<https://afdian.com/a/graft>

## 许可证

Apache-2.0 — 见 [LICENSE](LICENSE)。
