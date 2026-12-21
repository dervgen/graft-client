# graft-client

**`graft` 开源客户端组件仓（Apache-2.0）** — Open-core client components for **graft**:

- **`cmd/graft-agent/`（CLI，必需，可独立运行）** — 跨平台仅出站本地执行器（`linux` / `darwin` / `windows` × `amd64` / `arm64`，零 CGO、纯 Go 内嵌 SQLite WAL 审计库 `modernc.org/sqlite`）。**无需安装 Electron，仅凭 CLI 即可完整完成配对、运行、配置管理、会话/命令/文件/PR 审计与日志查看。**
- **`desktop/`（Electron 桌面端，可选）** — 独立零 Tecton 的 Electron 本地管理与日志查看界面（**零 `@dervgen/tecton-*` 依赖**，强制 `contextIsolation` + `sandbox` + 严格 CSP `connect-src 'none'`），通过回环 `graft-agent ui-api` 管理资源上限、日志保留策略、目录白名单、GitHub/GitLab 加密凭证，并实时查看/检索/清理本地操作记录与日志。
- **`extensions/graft-web-plugin/`（Chrome MV3 Side Panel，可选）** — 零构建伴生扩展，用于 Gemini Web 确认弹窗与风险策略（零 RPC/`fetch`/`XHR` 拦截）。
- **`plugins/playwright/`（可选本地 MCP stdio 插件）** — 独立 Node/Playwright 可选插件（ARIA 快照、≤ 2 MiB 截图、`credential_ref` 注入、永久硬拦截 `gemini.google.com` 与云元数据地址），与零 CGO 主二进制解耦。
- **`plugins/catalog.json`（MCP 插件预设目录）** — 11 项公开开源 MCP 预设（`playwright` 为 `bundled`，另含 `chrome-devtools`、`blender`、`unity`、`unreal`、`godot`、`houdini`、`comfyui`、`context7`、`postgres`、`sqlite` 社区预设），通过 `graft-agent plugin` CLI 管理，支持 `stdio` / `app_bridge` / `streamable_http` 三种传输。
- **`protocol/`** — 开放线协议规范（`contract.json`、`tools.json`）与 Go DTO / SSE 辅助库（`X-Graft-Protocol: 2026-12-21`）。
- **`scripts/demo_mock_console.go`** — 零外部依赖的回环模拟 `graft-console`，供开发者与 **Antigravity** 本地一键完成端到端安装与演示。

> **完整安装与 Antigravity 一键演示手册**：请参阅 [PLAYBOOK.md](PLAYBOOK.md)。

---

## 架构：CLI + 可选 Electron（双组件解耦）

```text
graft-agent = CLI (核心必需，可独立运行) + Electron Desktop (可选本地 GUI)
```

两者共享同一份本地目录（**100% 留存开发者本机，永不上传控制面**）：

| 文件 | 职责 | 权限 / 安全 |
|---|---|---|
| `<ConfigDir>/agent.json` | 控制台 URL、资源上限、`allowed_roots`、日志轮转与保留策略 | `0600` 原子写入 |
| `<ConfigDir>/agent.token` | `gagt1_*` 设备令牌 | `0600` 原子写入 |
| `<DataDir>/state/git-hosts.enc` (+ `.key`) | 本地 GitHub / GitLab PAT | AES-256-GCM，`0600` |
| `<DataDir>/logs/agent.db` | **本地 SQLite (WAL) 结构化审计库**（`sessions`、`operations`、`command_runs`、`file_accesses`、`pull_requests`；落盘前双侧脱敏，启用 `secure_delete(ON)`，启动单事务幂等回填旧 `operations.jsonl`） | `0600`（含 `-wal`/`-shm`），按 `retention_days` 清理过期操作（级联 `command_runs`/`file_accesses`、`pull_requests.operation_id` 置空、重算并清理空过期 `sessions`） |
| `<DataDir>/logs/operations.jsonl` | 兼容保留的旧版 JSONL 操作记录（自动导入至 `agent.db`） | `0600`，按 `retention_days` / `max_file_mb` 保留 |
| `<DataDir>/logs/agent.log` | **本地结构化运行日志**（JSONL；同时镜像可读文本至 stdout，落盘与输出双侧脱敏） | `0600`，按 `retention_days` / `max_file_mb` 保留 |

---

## 服务策略（Session 模型）

控制面（`graft-console`）采用统一的 **Session（活跃会话槽位）** 策略，避免干扰 Gemini Web 的 MCP 连接池：

| 套餐 | 最大并发 Session | 月费 | 有效期 | 调用量限制 | 备注 |
|---|---|---|---|---|---|
| **Free** | **1 个 session** | $0 | **可用 7 天**（自首次激活/建号起算） | **不限量**（`0`） | 体验完整本地执行与日志留存 |
| **Starter** | **2 个 session** | $4.9 | 按订阅周期续费 | **不限量**（`0`） | 适合双机轻量协作 |
| **Pro** | **5 个 session** | $9.9 | 按订阅周期续费 | **不限量**（`0`） | 适合多机协作（笔记本 / 台式机 / 云开发机） |
| **Ultra**（隐藏） | **不限量**（`0`） | 按内部方案 | 按订阅周期续费 | **不限量**（`0`） | 团队/重度多机不限活跃会话（`hidden: true`） |

> **注**：本地 `agent.db`（兼容旧 `operations.jsonl`）与 `agent.log` 始终留在开发者本机，不受云端套餐限制。

---

## 快速开始

### 1. 仅 CLI 模式（零 Node / 零 Electron 依赖）

```bash
# 编译当前平台二进制（零 CGO）
go build -o ./bin/graft-agent ./cmd/graft-agent        # Linux / macOS
# Windows (pwsh): go build -o .\bin\graft-agent.exe .\cmd\graft-agent

# 环境与路径自检（包含日志路径与 Electron 是否就绪）
./bin/graft-agent doctor

# 纯 CLI 配置资源上限、允许目录与日志策略
./bin/graft-agent config set --max-mode exec --max-memory-mb 4096 --log-level info --log-retention-days 30 --log-payload-mode preview
./bin/graft-agent config show

# 配对并运行出站隧道（零入站端口要求）
./bin/graft-agent login --console https://graft.example.com --name my-laptop
./bin/graft-agent run

# 查看本地状态、操作记录与日志（无需 Electron）
./bin/graft-agent status
./bin/graft-agent history --limit 50
./bin/graft-agent history --status error --json
./bin/graft-agent logs --lines 100 --level info
./bin/graft-agent logs --follow
```

### 2. CLI + Electron 桌面端（可选）

```bash
cd desktop
pnpm install
pnpm run check   # 零 Tecton 与 Electron 安全守门
pnpm run build   # 构建 Renderer (Vite) + Electron Main/Preload
cd ..

# 通过 CLI 启动桌面端（自动注入 GRAFT_AGENT_BIN 与 GRAFT_AGENT_CONFIG）
./bin/graft-agent ui
```

> 若未安装 Electron，`graft-agent ui` 会友好提示当前 CLI-only 模式可完全独立运行。

### 3. CLI 命令速查

| 命令 | 说明 |
|---|---|
| `login` / `pair` | 通过 Device Code（`XXXX-XXXX`）与 `graft-console` 配对 |
| `logout` | 吊销远端令牌并删除本地 `agent.token` |
| `run [--log-level <lvl>]` | 启动出站 SSE + POST 隧道，本地脱敏写入操作记录与日志 |
| `status [--json]` | 查看配对状态、沙箱档位、本地操作记录/日志条数与路径 |
| `doctor` | 检查 OS、`git`、`rg`、`bwrap`、沙箱档位、日志目录与可选 Electron 状态 |
| `config <show\|set>` | 纯 CLI 查看/修改控制台 URL、内存/磁盘上限、`allowed_roots` 与日志策略 |
| `history [--view ops\|sessions\|commands\|files\|prs] [--limit N] [--tool T] [--status S] [--session ID] [--workspace WS] [--repo R] [--path P] [--kind K] [--q Q] [--json] [--clear]` | 按视图查询、筛选或清空本地 SQLite 审计库（`agent.db`） |
| `logs [--lines N] [--level L] [--q Q] [--follow] [--json] [--clear]` | 查询、实时跟踪或清空本地 `agent.log` |
| `plugin <catalog\|list\|add\|enable\|disable\|remove\|doctor>` | 浏览并管理 `stdio` / `app_bridge` / `streamable_http` MCP 插件预设（默认全关，Windows 需避免 `.cmd` shim） |
| `ui [--desktop-dir <dir>]` | 启动可选 Electron 桌面端（缺失时提示 CLI 独立可用） |
| `ui-api --listen 127.0.0.1:0 --token-stdin` | 启动仅回环 + Bearer 鉴权的本地 HTTP API（供 Electron 调用） |
| `version` | 打印版本与平台信息 |

---

## 安全保证

1. **仅出站连接**：`graft-agent` 仅主动出站连接 HTTPS/443（回环地址允许 HTTP）。本地 `ui-api` 强制绑定 `127.0.0.1`/`localhost` 并校验 `>= 16` 字节一次性 Bearer 令牌。
2. **核心安全数据 100% 本地化**：资源上限、`allowed_roots`、GitHub/GitLab PAT（`git-hosts.enc`）、SSH 私钥、源码、**操作记录（`agent.db`）与日志（`agent.log`）**均仅保存在本机。
3. **落盘前双侧脱敏**：所有操作参数预览、argv、结果预览与结构化日志在写入磁盘及镜像 stdout 前均经过 `internal/telemetry.Redactor` 与敏感键名过滤。
4. **加固零 Tecton Electron**：`desktop/` 强制 `contextIsolation: true`、`nodeIntegration: false`、`sandbox: true`、CSP `connect-src 'none'`，禁止 `dangerouslySetInnerHTML`。
5. **诚实沙箱档位与桥接能力**：当前实现仅在 Linux 且检测到 `bwrap` 时上报 `linux_bwrap`，其余平台如实上报 `unsandboxed_trusted`（待原生 Seatbelt/JobObject runner 落地后再启用对应档位）。未接入宿主桥接的能力（当前为 `fork_workspace` / GitHub / SSH / Colab）会在心跳与 `doctor` 中如实屏蔽并告警。
6. **零 RPC 拦截**：`extensions/graft-web-plugin` 严禁拦截 `fetch`/`XHR` 或读取 Gemini Web Cookie/CDP/WebChannel。
7. **插件最小权限与 SSRF 护栏**：MCP 插件默认关闭，工具风险档位与 `tool_tier_overrides` 只允许单调收紧；`env` 禁止覆盖系统/加载器/`GRAFT_*`/云与 Git 令牌，`secret_env` / `secret_header_env` 仅引用宿主环境变量名并自动脱敏；`streamable_http` 远端强制 HTTPS、拦截元数据 IP 与 `gemini.google.com` 等域名且限制同源重定向。

---

## 验证命令

```bash
# Go 协议与 Agent 测试（含本地操作记录、日志脱敏、轮转、ui-api 与 Runner 记录测试）
go test -count=1 ./protocol/... ./internal/agent/...

# 跨平台零 CGO 构建
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent

# Electron 零 Tecton 与安全守门
node desktop/test/check-no-tecton.mjs

# Chrome 扩展测试（Node 22+）
node --test extensions/graft-web-plugin/test/*.test.mjs

# 开源卫生检查（无私有依赖、无内网 IP、无私钥）
bash scripts/check-oss-hygiene.sh
```

## 许可证

Apache-2.0 — 见 [LICENSE](LICENSE)。
