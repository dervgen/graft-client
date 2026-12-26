# graft-client 安装与端到端演示 Playbook（Antigravity Ready）

本手册专为 **开发者** 与 **Antigravity AI Agent** 设计，确保能够在 **Windows (`pwsh`) / macOS / Linux** 上完成：
1. **CLI-only 独立安装与配置**（零 Node/Electron 依赖即可完整运行）
2. **可选 Electron 桌面端构建与安全自检**（查看配置、加密凭证与本地操作记录/日志）
3. **零外部服务器依赖的端到端本地演示**（使用内置 `scripts/demo_mock_console.go` 完成配对 → 出站隧道 → 下发工具调用 → 本地执行与脱敏 → 操作记录与日志落盘 → CLI & Electron 回读）
4. **连接真实 `graft-server` 与双维配额套餐说明**（Free: 1 agent / 1 MCP session / 7 天 / 不限量；Starter: 2 / 2；Pro: 5 / 5；Ultra: 不限量）

---

## 0. 给 Antigravity 的一键执行指令（直接复制粘贴）

将下面这段提示词直接发给 Antigravity 即可自动完成安装、验证与端到端演示：

```text
请严格按照 graft-client/PLAYBOOK.md 完成以下安装、验证与本地端到端演示（使用隔离临时目录，不要修改我的个人 ~/.graft-agent 配置）：
1. 检查 Go（>= 1.27.4）与可选 Node/pnpm 环境，构建 ./bin/graft-agent（Windows 为 .\bin\graft-agent.exe）。
2. 运行 graft-agent version、graft-agent doctor 和基础测试（go test -count=1 ./internal/tools/... ./internal/agent/... && node desktop/test/check-no-tecton.mjs）。
3. 使用临时目录作为 demo 配置与数据目录，通过 graft-agent config set 验证纯 CLI 配置能力（max_mode=read、log_level=info、payload_mode=preview）。
4. 启动 scripts/demo_mock_console.go（127.0.0.1 回环端口、--auto-approve），执行 graft-agent login 配对并运行 graft-agent run 接收演示调用（list_workspaces 成功 + list_files 缺工作区错误演示），完成后停止后台进程。
5. 运行 graft-agent status --json、graft-agent history --limit 20 和 graft-agent logs --lines 50 验证本地操作记录与日志已正确落盘且无明文 token 泄露。
6. 启动一次回环 graft-agent ui-api（随机 token 经 stdin 传入），验证 GET /local/v1/status、/local/v1/operations、/local/v1/logs 返回 200 且包含本次演示记录。
7. 如果已安装 pnpm 且我需要桌面端，继续在 desktop/ 执行 pnpm install && pnpm run check && pnpm run build，并用 GRAFT_AGENT_CONFIG 指向演示配置启动 graft-agent ui 展示 Activity & Logs 页面；否则明确报告 CLI-only 演示已全部通过。
8. 最后输出每一步的真实执行结果与清理临时目录的命令。
```

---

## 1. 架构总览

```mermaid
flowchart LR
  Console["graft-console\n(或 demo_mock_console.go)"]
  subgraph Local["开发者本机 (100% 核心安全数据留存本地)"]
    CLI["graft-agent CLI (必需，可独立运行)\nlogin / run / config / history / logs / ui"]
    Files[("~/.graft-agent\nagent.json · agent.token\ngit-hosts.enc\nlogs/agent.db (WAL)\nlogs/operations.jsonl (compat)\nlogs/agent.log")]
    UIAPI["graft-agent ui-api\n127.0.0.1:0 + stdin Bearer"]
    Electron["desktop/ Electron UI (可选)\nZero-Tecton · CSP connect-src 'none'"]
  end
  Plugin["graft-web-plugin (可选)\nChrome MV3 Side Panel"]

  CLI -- "仅出站 HTTPS\nSSE + POST" --> Console
  CLI -- "读写 + 脱敏" --> Files
  UIAPI -- "读写 + 脱敏" --> Files
  Electron -- "Electron IPC\n回环 Bearer" --> UIAPI
  Plugin -. "纯本地 Side Panel\n零 RPC / 不直连 Console" .-> Electron
```

---

## 2. 环境要求与组件矩阵

| 组件 | 必需？ | 依赖 | 说明 |
|---|---|---|---|
| **`graft-agent` CLI** | **必需** | Go `1.27.4+`（编译期）；**运行时零依赖** | 完整支持配对、隧道、配置管理、操作记录与日志查看 |
| **Electron Desktop (`desktop/`)** | 可选 | Node `22+`、`pnpm` | 本地可视化配置 + 加密 Git 凭证 + **Activity & Logs** 实时查看 |
| **`graft-web-plugin`** | 可选 | Chrome `114+` | Gemini Web 侧边栏确认与监控插件（零构建依赖） |

可选自检命令：

- **Windows (`pwsh`)**：
  ```powershell
  go version
  node -v; pnpm -v
  ```
- **macOS / Linux (`bash`)**：
  ```bash
  go version
  node -v; pnpm -v
  ```

---

## 3. 安装步骤

### 方式 A：CLI-only 独立安装（推荐最小部署）

- **Windows (`pwsh`)**：
  ```powershell
  cd graft-client
  New-Item -ItemType Directory -Force -Path .\bin | Out-Null
  go build -trimpath -o .\bin\graft-agent.exe .\cmd\graft-agent
  .\bin\graft-agent.exe version
  .\bin\graft-agent.exe doctor
  ```
- **macOS / Linux (`bash`)**：
  ```bash
  cd graft-client
  mkdir -p ./bin
  CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent
  ./bin/graft-agent version
  ./bin/graft-agent doctor
  ```

**预期输出（关键字段）**：
- `sandbox_tier=...`（仅 Linux 且检测到 `bwrap` 时上报 `linux_bwrap`；macOS、Windows 或未装 `bwrap` 的 Linux 如实上报 `unsandboxed_trusted`）
- `wired_bridges=7/7 (...)`（当 `git` 可用且 `git-hosts.enc` 正常时 `unwired_capabilities=none`）
- `logs_dir=...`、`audit_db=.../agent.db`、`operations_file=.../operations.jsonl`、`log_file=.../agent.log`
- 未装 Electron 时显示 `electron_ui=not installed (CLI-only mode fully supported)` — 这是正常状态。

### 方式 B：加装可选 Electron 桌面端

```bash
cd graft-client/desktop
pnpm install
# pnpm v10 默认跳过 install script；若未生成 electron 运行时二进制，可执行：
# node node_modules/electron/install.js
pnpm run typecheck # 严格检查 Renderer 与 Electron Main/Preload
pnpm run check     # 必须输出: desktop-check OK: zero Tecton, hardened Electron + CSP verified.
pnpm run build     # 生成 dist/ 和 dist-electron/
cd ..
```

安装完成后再运行 `./bin/graft-agent doctor`（Windows `.\bin\graft-agent.exe doctor`），应看到 `electron_ui=ready (...)`。

### 方式 C：加载可选 Chrome 侧边栏插件

1. 打开 `chrome://extensions`，开启 **开发者模式 / Developer mode**。
2. 点击 **加载已解压的扩展程序 / Load unpacked**，选择 `graft-client/extensions/graft-web-plugin`。

---

## 4. 零外部服务器端到端本地演示

使用内置 `scripts/demo_mock_console.go` 启动一个仅绑定 `127.0.0.1` 的模拟控制台，**全程隔离在临时目录**，不会污染真实配置。

### Windows (`pwsh`)

```powershell
# 0. 准备隔离临时目录与配置文件路径
$demoRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("graft-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Force -Path $demoRoot | Out-Null
$demoCfg  = Join-Path $demoRoot "agent.json"
$demoData = Join-Path $demoRoot "data"
$demoTok  = Join-Path $demoRoot "agent.token"
$bin      = Resolve-Path ".\bin\graft-agent.exe"

# 1. 初始化隔离 agent.json 并验证纯 CLI 配置命令（UTF-8 无 BOM，兼容 pwsh 7 与 PowerShell 5.1）
$demoJson = @{
  agent_name = "demo-local-agent"
  data_dir   = $demoData
  token_file = $demoTok
  max_mode   = "read"
} | ConvertTo-Json
[System.IO.File]::WriteAllText($demoCfg, $demoJson, [System.Text.UTF8Encoding]::new($false))

& $bin config set --config $demoCfg --max-memory-mb 2048 --log-level info --log-retention-days 3 --log-payload-mode preview
& $bin config show --config $demoCfg

# 2. 编译并启动回环模拟 graft-console（直接执行二进制避免 go run 残留子进程）
$mockBin  = Join-Path $demoRoot "demo_mock_console.exe"
go build -o $mockBin ./scripts/demo_mock_console.go
$mockLog  = Join-Path $demoRoot "mock.log"
$mockProc = Start-Process -FilePath $mockBin -ArgumentList "--listen","127.0.0.1:18790","--auto-approve" -RedirectStandardOutput $mockLog -PassThru -NoNewWindow
for ($i = 0; $i -lt 20; $i++) {
  if ((Test-Path $mockLog) -and ((Get-Content $mockLog -Raw -ErrorAction SilentlyContinue) -match "READY ")) { break }
  Start-Sleep -Milliseconds 100
}
Get-Content $mockLog

# 3. 配对（auto-approve 会自动通过；加 --open 可自动打开浏览器）
& $bin login --config $demoCfg --console http://127.0.0.1:18790 --name demo-local-agent

# 4. 启动出站隧道执行演示调用（mock console 下发 2 个调用后自动退出）
$agentProc = Start-Process -FilePath $bin -ArgumentList "run","--config",$demoCfg -PassThru -NoNewWindow
$mockProc.WaitForExit(15000) | Out-Null
Start-Sleep -Seconds 1
if (-not $agentProc.HasExited) { Stop-Process -Id $agentProc.Id -Force }

# 5. 纯 CLI 查看状态、操作记录与日志（无需 Electron）
& $bin status  --config $demoCfg --json
& $bin history --config $demoCfg --limit 20
& $bin logs    --config $demoCfg --lines 50

# 6. 验证回环 ui-api（模拟 Electron IPC 后端；兼容 pwsh 7 与 PowerShell 5.1）
$tokBytes = New-Object byte[] 24
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($tokBytes)
$rng.Dispose()
$uiTok = [System.BitConverter]::ToString($tokBytes).Replace("-", "").ToLowerInvariant()
$psi = [System.Diagnostics.ProcessStartInfo]::new($bin, "ui-api --config `"$demoCfg`" --listen 127.0.0.1:0 --token-stdin")
$psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
$uiProc = [System.Diagnostics.Process]::Start($psi)
$uiProc.StandardInput.WriteLine($uiTok); $uiProc.StandardInput.Close()
$addr = ($uiProc.StandardOutput.ReadLine() | ConvertFrom-Json).addr
$hdr  = @{ Authorization = "Bearer $uiTok" }
Invoke-RestMethod -Uri "http://$addr/local/v1/status"     -Headers $hdr | ConvertTo-Json -Depth 4
Invoke-RestMethod -Uri "http://$addr/local/v1/operations" -Headers $hdr | ConvertTo-Json -Depth 4
Invoke-RestMethod -Uri "http://$addr/local/v1/logs"       -Headers $hdr | ConvertTo-Json -Depth 4
$uiProc.Kill()

# 7. （可选）启动 Electron 桌面端可视化查看本次演示记录与日志，或直接在桌面端 Account & Tunnel Session 卡片完成登录/连接/轮换/登出
# （交互演示配对时可给 demo_mock_console 加 --stay 保持常驻）
# $env:GRAFT_AGENT_CONFIG = $demoCfg
# & $bin ui --config $demoCfg

# 8. 清理临时目录
# Remove-Item -Recurse -Force $demoRoot
```

### macOS / Linux (`bash`)

```bash
set -euo pipefail
DEMO_ROOT="$(mktemp -d -t graft-demo-XXXXXX)"
DEMO_CFG="${DEMO_ROOT}/agent.json"
BIN="./bin/graft-agent"

# 1. 初始化隔离配置并用纯 CLI 修改
cat > "${DEMO_CFG}" <<EOF
{
  "agent_name": "demo-local-agent",
  "data_dir": "${DEMO_ROOT}/data",
  "token_file": "${DEMO_ROOT}/agent.token",
  "max_mode": "read"
}
EOF
"${BIN}" config set --config "${DEMO_CFG}" --max-memory-mb 2048 --log-level info --log-retention-days 3 --log-payload-mode preview
"${BIN}" config show --config "${DEMO_CFG}"

# 2. 编译并启动回环模拟 graft-console
MOCK_BIN="${DEMO_ROOT}/demo_mock_console"
go build -o "${MOCK_BIN}" ./scripts/demo_mock_console.go
"${MOCK_BIN}" --listen 127.0.0.1:18790 --auto-approve > "${DEMO_ROOT}/mock.log" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 20); do
  grep -q '^READY ' "${DEMO_ROOT}/mock.log" 2>/dev/null && break
  sleep 0.1
done
cat "${DEMO_ROOT}/mock.log"

# 3. 配对
"${BIN}" login --config "${DEMO_CFG}" --console http://127.0.0.1:18790 --name demo-local-agent

# 4. 运行 agent 接收演示工具调用（mock 完成 2 次调用后自动退出）
"${BIN}" run --config "${DEMO_CFG}" > "${DEMO_ROOT}/agent.out" 2>&1 &
AGENT_PID=$!
wait "${MOCK_PID}" || true
sleep 1
kill "${AGENT_PID}" 2>/dev/null || true
wait "${AGENT_PID}" 2>/dev/null || true

# 5. CLI 查看状态、操作记录与日志
"${BIN}" status  --config "${DEMO_CFG}" --json
"${BIN}" history --config "${DEMO_CFG}" --limit 20
"${BIN}" logs    --config "${DEMO_CFG}" --lines 50

# 6. 可选：启动 Electron 桌面端查看 Activity & Logs
# "${BIN}" ui --config "${DEMO_CFG}"

# 7. 清理临时目录
# rm -rf "${DEMO_ROOT}"
```

### 预期演示验收标准

| 检查点 | 预期结果 |
|---|---|
| `mock.log` | 含 `PAIR_APPROVED device_id=agt_000000000001`、`AGENT_CONNECTED`、`RESULT call_id=call_0000000000000001`、`RESULT call_id=call_0000000000000002`、`DEMO_COMPLETE results=2` |
| `graft-agent status --json` | `paired: true`、`operations_count >= 5`（`config_update`, `pair`, `agent_start`, 2× `tool_call`, `agent_stop`）、`logs_count >= 3` |
| `graft-agent history` | 能看到 `tool_call:list_workspaces`（`completed`）和 `tool_call:list_files`（`error`），以及 `pair` / `config_update` |
| `graft-agent logs` | 能看到 `starting graft-agent`、`connected to graft-console`、`tool call finished` |
| 脱敏检查 | `agent.db`（及兼容 `operations.jsonl`）与 `agent.log` 中**绝对不含**明文 `gagt1_demo_local_token_not_for_production` |
| `ui-api` | `/local/v1/status`、`/local/v1/operations`、`/local/v1/logs` 携带 Bearer 返回 `200`，不带令牌返回 `401` |

---

## 5. 连接真实 `graft-server` 与 Session 服务策略

1. 在服务端个人门户（`/console/app`）登录 OIDC 账号。
2. 本机执行（可加 `--open` 自动打开浏览器；无头环境可用 `--auth-key-file <path>` 或通过 `--token-stdin` 传入既有 `gagt1_*` 令牌；也可以直接启动可选 `graft-agent ui` 在 **Account & Tunnel Session** 卡片完成配对、连接/断开、轮换与登出）：
   ```bash
   ./bin/graft-agent login --console https://<your-graft-server> --name my-laptop
   ```
   将终端打印的 `XXXX-XXXX` 配对码填入个人门户 **Allow Pairing** 并点击 **Allow Access**。
3. 启动 `./bin/graft-agent run`（或 `graft-agent daemon`），并在需要时通过 `./bin/graft-agent status --verify`、`./bin/graft-agent history`、`./bin/graft-agent logs --follow` 或 `./bin/graft-agent logout` 管理连接与本地审计记录。
4. （可选）在个人门户 **Task Records**（`/console/app?tab=tasks`）通过端到端加密 WebRTC DataChannel（`graft-tasks-v1`）直接查看本地 `agent.db`、`agent.log`、主机名与进程资源快照；服务端不保存任何任务副本，执行 `history --clear` 或 `logs --clear` 后记录即永久消失并实时清空已打开的查看页。如需禁止远程查看，可在 `agent.json` 中设置 `"allow_remote_view": false`（支持热重载）。

### Agent 配额与 MCP 并发策略速查

| 套餐 | 最大 Agent 数（已配对 / 在线） | 传输 `Mcp-Session-Id`（`max_sessions`） | 在途 MCP 请求并发（`max_concurrent_calls`） | 月费 | 有效期 | 调用量 |
|---|---|---|---|---|---|---|
| **Free** | **1** / **1** | **不限**（`0`） | **暂不设限**（`0`） | $0 | **7 天**（自首次建号/启用起算） | **不限量** |
| **Starter** | **2** / **2** | **不限**（`0`） | **暂不设限**（`0`） | $4.9 | 按订阅周期 | **不限量** |
| **Pro** | **5** / **5** | **不限**（`0`） | **暂不设限**（`0`） | $9.9 | 按订阅周期 | **不限量** |
| **Ultra**（隐藏 / 未来不限） | **不限量** | **不限**（`0`） | **暂不设限**（`0`） | 按内部方案 | 按订阅周期 | **不限量** |

超过套餐 Agent 上限或 Free 7 天试用到期时，`graft-console` 会拒绝新的接入并返回升级提示（不影响本机已存 `agent.db` 操作记录、日志与配置）。传输层 `Mcp-Session-Id` 与在途工具请求并发默认均不设商业上限；如需查看或清理历史会话，仍可使用 `list_sessions(status="active")`、`close_session` 或控制台 `/console/app`（及 `?tab=sessions`）。

---

## 6. 故障排查

| 现象 | 排查方式 |
|---|---|
| `graft-agent ui` 提示 Electron 未安装 | 正常现象：CLI-only 可完全独立运行；如需 GUI，在 `desktop/` 执行 `pnpm install && pnpm run build` |
| `graft-agent history` 为空 | 运行 `graft-agent doctor` 核对 `agent.db`（兼容旧 `operations.jsonl`）路径；确认 `run` 时使用相同的 `--config` |
| 日志过多占用空间 | 通过 `graft-agent config set --log-retention-days 3 --log-max-file-mb 5 --log-payload-mode metadata` 调整策略（上限 3 天），或执行 `graft-agent logs --clear` / `history --clear` |
| `ui-api` 返回 `refusing non-loopback bind` | 安全限制：`ui-api` 仅允许绑定 `127.0.0.1` 或 `localhost` |
| `login` 报错 `non-loopback http://` | 远程控制台必须使用 `https://`；`http://` 仅放行回环演示地址 |
| Windows 测试 `sandbox_profiles_test` | 确保运行最新代码（已统一使用 POSIX `path.Clean` 生成 macOS SBPL 路径） |

---

## 7. 使用 Antigravity 联调本地 `stdio` 插件（可选）

可将 **Antigravity** 作为快速联调客户端，先单独验证本机 MCP `stdio` 插件（如 `plugins/playwright`）的工具描述与报错边界，再接入目标远程 Web 客户端做最终完整验收（Antigravity 与远程 Web 客户端在 OAuth 回调域名、指令注入与确认弹窗粒度上存在差异，联调通过后仍须在目标 Web 客户端实测一次）。

### 7.1 在 `~/.gemini/config/mcp_config.json` 直连 `plugins/playwright`

> **Windows 注意**：请直接指向 `node.exe` 与 JS 入口文件，避免使用 `.cmd` / `.bat` shim；所有诊断日志必须写入 `stderr`，禁止污染 `stdout` JSON-RPC 流。

```json
{
  "mcpServers": {
    "graft-playwright-local": {
      "command": "node",
      "args": ["/absolute/path/to/graft-client/plugins/playwright/server.mjs"],
      "timeoutSeconds": 60
    }
  }
}
```

Windows 示例可将 `"command"` 设为 `"node.exe"` 并将入口路径改为绝对路径（如 `"C:/path/to/graft-client/plugins/playwright/server.mjs"`）。

### 7.2 联调验证要点

1. 先运行插件自带单测（`cd plugins/playwright && npm test`）确认策略护栏绿灯。
2. 在 Antigravity 中确认工具列表可正常加载，调用 `navigate` 访问本地 `http://127.0.0.1:<port>` 测试页并通过 `snapshot` / `screenshot` 检查回传体积（`<= 2 MiB`）。
3. 反向验证：对受限域名与云元数据地址（详见 `plugins/playwright/README.md`）必须被策略硬拦截。
4. 联调结束后从 `~/.gemini/config/mcp_config.json` 移除临时条目，避免常驻拉起浏览器子进程。
