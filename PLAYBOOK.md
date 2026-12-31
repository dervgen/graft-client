# graft-client Installation & End-to-End Demo Playbook (Antigravity Ready)

This playbook is designed for **developers** and **Antigravity AI Agents** to run cleanly across **Windows (`pwsh`) / macOS / Linux**:
1. **Standalone CLI-only installation and configuration** (zero Node/Electron dependencies required)
2. **Optional Electron Desktop build and security self-check** (inspect config, encrypted credentials, and local operations/logs)
3. **Zero-external-server end-to-end local demo** (using built-in `scripts/demo_mock_console.go` for pairing -> outbound tunnel -> tool call dispatch -> local execution & redaction -> operation history & log persistence -> CLI & Electron readback)
4. **Connecting to a real `graft-server` & dual-dimension quota plan overview** (Free: 1 agent / 7 days / unlimited calls; Starter: 2 agents; Pro: 5 agents; Ultra: unlimited)

---

## 0. One-Shot Prompt for Antigravity (Copy & Paste)

Send the following prompt directly to Antigravity to automate installation, verification, and the local end-to-end demo:

```text
Follow graft-client/PLAYBOOK.md strictly to complete installation, verification, and the isolated local end-to-end demo (use an isolated temporary directory; do NOT modify my personal ~/.graft-agent config):
1. Check Go (>= 1.27.4) and optional Node/pnpm, then build ./bin/graft-agent (.\bin\graft-agent.exe on Windows).
2. Run graft-agent version, graft-agent doctor, and baseline tests (go test -count=1 ./internal/tools/... ./internal/agent/... && node desktop/test/check-no-tecton.mjs).
3. Use a temporary directory for demo config and data, and verify pure CLI configuration via graft-agent config set (max_mode=read, log_level=info, payload_mode=preview).
4. Start scripts/demo_mock_console.go (127.0.0.1 loopback port, --auto-approve), pair with graft-agent login, and run graft-agent run to execute the demo calls (list_workspaces success + list_files missing-workspace error), then stop background processes.
5. Run graft-agent status --json, graft-agent history --limit 20, and graft-agent logs --lines 50 to confirm local operation history and logs are persisted with zero plaintext token leaks.
6. Start a loopback graft-agent ui-api (passing a random token via stdin) and verify GET /local/v1/status, /local/v1/operations, and /local/v1/logs return 200 with the demo records.
7. If pnpm is installed and I want the desktop UI, run pnpm install && pnpm run check && pnpm run build in desktop/, then launch graft-agent ui with GRAFT_AGENT_CONFIG pointing to the demo config to view Activity & Logs; otherwise report that the CLI-only demo passed in full.
8. Report actual command outcomes for each step and provide the cleanup command for the temporary directory.
```

---

## 1. Architecture Overview

```mermaid
flowchart LR
  Console["graft-console\n(or demo_mock_console.go)"]
  subgraph Local["Developer Machine (100% Core Security Data Stays Local)"]
    CLI["graft-agent CLI (Required, Standalone)\nlogin / run / config / history / logs / ui"]
    Files[("~/.graft-agent\nagent.json · agent.token\ngit-hosts.enc\nlogs/agent.db (WAL)\nlogs/operations.jsonl (compat)\nlogs/agent.log")]
    UIAPI["graft-agent ui-api\n127.0.0.1:0 + stdin Bearer"]
    Electron["desktop/ Electron UI (Optional)\nZero-Tecton · CSP connect-src 'none'"]
  end

  CLI -- "Outbound-Only HTTPS\nSSE + POST" --> Console
  CLI -- "Read/Write + Redact" --> Files
  UIAPI -- "Read/Write + Redact" --> Files
  Electron -- "Electron IPC\nLoopback Bearer" --> UIAPI
```

---

## 2. Requirements & Component Matrix

| Component | Required? | Dependencies | Notes |
|---|---|---|---|
| **`graft-agent` CLI** | **Required** | Go `1.27.4+` (build-time); **zero runtime dependencies** | Full support for pairing, tunnel, config management, operation history, and log inspection |
| **Electron Desktop (`desktop/`)** | Optional | Node `22+`, `pnpm` | Local visual settings + encrypted Git credentials + live **Activity & Logs** viewer |

> **Recommended Gemini Web Mode**: Use **Task mode** in Gemini Web (`gemini.google.com`) for all multi-step Graft workflows — no Chrome extension is required.

Optional environment check:

- **Windows (`pwsh`)**:
  ```powershell
  go version
  node -v; pnpm -v
  ```
- **macOS / Linux (`bash`)**:
  ```bash
  go version
  node -v; pnpm -v
  ```

---

## 3. Installation

### Option A: Standalone CLI-Only Install (Recommended Minimal Setup)

- **Windows (`pwsh`)**:
  ```powershell
  cd graft-client
  New-Item -ItemType Directory -Force -Path .\bin | Out-Null
  go build -trimpath -o .\bin\graft-agent.exe .\cmd\graft-agent
  .\bin\graft-agent.exe version
  .\bin\graft-agent.exe doctor
  ```
- **macOS / Linux (`bash`)**:
  ```bash
  cd graft-client
  mkdir -p ./bin
  CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent
  ./bin/graft-agent version
  ./bin/graft-agent doctor
  ```

**Expected Output (Key Fields)**:
- `sandbox_tier=...` (reports `linux_bwrap` only on Linux when `bwrap` is detected; macOS, Windows, and Linux without `bwrap` honestly report `unsandboxed_trusted`)
- `wired_bridges=7/7 (...)` (`unwired_capabilities=none` when `git` is available and `git-hosts.enc` is healthy)
- `logs_dir=...`, `audit_db=.../agent.db`, `operations_file=.../operations.jsonl`, `log_file=.../agent.log`
- Without Electron installed, `electron_ui=not installed (CLI-only mode fully supported)` — this is normal.

### Option B: Add Optional Electron Desktop UI

```bash
cd graft-client/desktop
pnpm install
# pnpm v10 skips install scripts by default; if the electron binary was not downloaded, run:
# node node_modules/electron/install.js
pnpm run typecheck # Strict checks for Renderer and Electron Main/Preload
pnpm run check     # Must output: desktop-check OK: zero Tecton, hardened Electron + CSP verified.
pnpm run build     # Builds dist/ and dist-electron/
cd ..
```

Afterwards, re-run `./bin/graft-agent doctor` (Windows: `.\bin\graft-agent.exe doctor`); you should see `electron_ui=ready (...)`.

---

## 4. Zero-Server End-to-End Local Demo

Uses the built-in `scripts/demo_mock_console.go` to launch a loopback-only (`127.0.0.1`) mock console inside an **isolated temporary directory** without touching your real configuration.

### Windows (`pwsh`)

```powershell
# 0. Prepare isolated temp directory and config paths
$demoRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("graft-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Force -Path $demoRoot | Out-Null
$demoCfg  = Join-Path $demoRoot "agent.json"
$demoData = Join-Path $demoRoot "data"
$demoTok  = Join-Path $demoRoot "agent.token"
$bin      = Resolve-Path ".\bin\graft-agent.exe"

# 1. Initialize isolated agent.json and test CLI config commands (UTF-8 no-BOM, pwsh 7 & PowerShell 5.1 compatible)
$demoJson = @{
  agent_name = "demo-local-agent"
  data_dir   = $demoData
  token_file = $demoTok
  max_mode   = "read"
} | ConvertTo-Json
[System.IO.File]::WriteAllText($demoCfg, $demoJson, [System.Text.UTF8Encoding]::new($false))

& $bin config set --config $demoCfg --max-memory-mb 2048 --log-level info --log-retention-days 3 --log-payload-mode preview
& $bin config show --config $demoCfg

# 2. Build and start loopback mock graft-console (run compiled binary to avoid stray go run child processes)
$mockBin  = Join-Path $demoRoot "demo_mock_console.exe"
go build -o $mockBin ./scripts/demo_mock_console.go
$mockLog  = Join-Path $demoRoot "mock.log"
$mockProc = Start-Process -FilePath $mockBin -ArgumentList "--listen","127.0.0.1:18790","--auto-approve" -RedirectStandardOutput $mockLog -PassThru -NoNewWindow
for ($i = 0; $i -lt 20; $i++) {
  if ((Test-Path $mockLog) -and ((Get-Content $mockLog -Raw -ErrorAction SilentlyContinue) -match "READY ")) { break }
  Start-Sleep -Milliseconds 100
}
Get-Content $mockLog

# 3. Pair (--auto-approve approves automatically; add --open to launch browser)
& $bin login --config $demoCfg --console http://127.0.0.1:18790 --name demo-local-agent

# 4. Run outbound tunnel for demo calls (mock console exits after dispatching 2 calls)
$agentProc = Start-Process -FilePath $bin -ArgumentList "run","--config",$demoCfg -PassThru -NoNewWindow
$mockProc.WaitForExit(15000) | Out-Null
Start-Sleep -Seconds 1
if (-not $agentProc.HasExited) { Stop-Process -Id $agentProc.Id -Force }

# 5. Inspect status, operations, and logs via CLI (no Electron required)
& $bin status  --config $demoCfg --json
& $bin history --config $demoCfg --limit 20
& $bin logs    --config $demoCfg --lines 50

# 6. Verify loopback ui-api (simulates Electron IPC backend; pwsh 7 & PowerShell 5.1 compatible)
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

# 7. (Optional) Launch Electron Desktop UI to inspect demo records and logs, or manage login/connect/rotate/logout in Account & Tunnel Session
# (Pass --stay to demo_mock_console to keep it running for interactive pairing demos)
# $env:GRAFT_AGENT_CONFIG = $demoCfg
# & $bin ui --config $demoCfg

# 8. Clean up temporary directory
# Remove-Item -Recurse -Force $demoRoot
```

### macOS / Linux (`bash`)

```bash
set -euo pipefail
DEMO_ROOT="$(mktemp -d -t graft-demo-XXXXXX)"
DEMO_CFG="${DEMO_ROOT}/agent.json"
BIN="./bin/graft-agent"

# 1. Initialize isolated config and update via CLI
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

# 2. Build and start loopback mock graft-console
MOCK_BIN="${DEMO_ROOT}/demo_mock_console"
go build -o "${MOCK_BIN}" ./scripts/demo_mock_console.go
"${MOCK_BIN}" --listen 127.0.0.1:18790 --auto-approve > "${DEMO_ROOT}/mock.log" 2>&1 &
MOCK_PID=$!
for _ in $(seq 1 20); do
  grep -q '^READY ' "${DEMO_ROOT}/mock.log" 2>/dev/null && break
  sleep 0.1
done
cat "${DEMO_ROOT}/mock.log"

# 3. Pair
"${BIN}" login --config "${DEMO_CFG}" --console http://127.0.0.1:18790 --name demo-local-agent

# 4. Run agent to execute demo tool calls (mock exits after 2 calls)
"${BIN}" run --config "${DEMO_CFG}" > "${DEMO_ROOT}/agent.out" 2>&1 &
AGENT_PID=$!
wait "${MOCK_PID}" || true
sleep 1
kill "${AGENT_PID}" 2>/dev/null || true
wait "${AGENT_PID}" 2>/dev/null || true

# 5. Inspect status, operations, and logs via CLI
"${BIN}" status  --config "${DEMO_CFG}" --json
"${BIN}" history --config "${DEMO_CFG}" --limit 20
"${BIN}" logs    --config "${DEMO_CFG}" --lines 50

# 6. Optional: launch Electron Desktop UI to inspect Activity & Logs
# "${BIN}" ui --config "${DEMO_CFG}"

# 7. Clean up temporary directory
# rm -rf "${DEMO_ROOT}"
```

### Expected Demo Acceptance Criteria

| Checkpoint | Expected Result |
|---|---|
| `mock.log` | Contains `PAIR_APPROVED device_id=agt_000000000001`, `AGENT_CONNECTED`, `RESULT call_id=call_0000000000000001`, `RESULT call_id=call_0000000000000002`, `DEMO_COMPLETE results=2` |
| `graft-agent status --json` | `paired: true`, `operations_count >= 5` (`config_update`, `pair`, `agent_start`, 2x `tool_call`, `agent_stop`), `logs_count >= 3` |
| `graft-agent history` | Shows `tool_call:list_workspaces` (`completed`), `tool_call:list_files` (`error`), plus `pair` / `config_update` |
| `graft-agent logs` | Shows `starting graft-agent`, `connected to graft-console`, `tool call finished` |
| Redaction Check | `agent.db` (and legacy `operations.jsonl`) and `agent.log` contain **zero** plaintext `gagt1_*` tokens |
| `ui-api` | `/local/v1/status`, `/local/v1/operations`, `/local/v1/logs` return `200` with Bearer token and `401` without it |

---

## 5. Connecting to a Real `graft-server` & Session Policy

1. Sign in to your personal portal (`/console/app`) with OIDC.
2. On your local machine (add `--open` to open the browser automatically; for headless setups use `--auth-key-file <path>` or pipe an existing `gagt1_*` token via `--token-stdin`; or launch optional `graft-agent ui` and manage pairing/connect/disconnect/rotate/logout in the **Account & Tunnel Session** card):
   ```bash
   ./bin/graft-agent login --console https://<your-graft-server> --name my-laptop
   ```
   Enter the printed `XXXX-XXXX` pairing code under **Allow Pairing** in the personal portal and click **Allow Access**.
3. Start `./bin/graft-agent run` (or `graft-agent daemon`), and manage connections and local audit history with `./bin/graft-agent status --verify`, `./bin/graft-agent history`, `./bin/graft-agent logs --follow`, or `./bin/graft-agent logout`.
4. (Optional) View local `agent.db`, `agent.log`, hostname, and process resource snapshots directly from **Task Records** (`/console/app?tab=tasks`) over an end-to-end encrypted WebRTC DataChannel (`graft-tasks-v1`). The server stores zero copies of task records; running `history --clear` or `logs --clear` permanently deletes them and clears open viewer pages in real time. To disable remote viewing, set `"allow_remote_view": false` in `agent.json` (hot-reloaded).

### Agent Quotas & MCP Concurrency Policy

| Plan | Max Agents (Paired / Online) | Transport `Mcp-Session-Id` (`max_sessions`) | In-Flight MCP Calls (`max_concurrent_calls`) | Monthly Price | Validity | Call Volume |
|---|---|---|---|---|---|---|
| **Free** | **1** / **1** | **Unlimited** (`0`) | **Unlimited** (`0`) | $0 | **7 days** (from initial account creation/activation) | **Unlimited** |
| **Starter** | **2** / **2** | **Unlimited** (`0`) | **Unlimited** (`0`) | $4.9 | Subscription period | **Unlimited** |
| **Pro** | **5** / **5** | **Unlimited** (`0`) | **Unlimited** (`0`) | $9.9 | Subscription period | **Unlimited** |
| **Ultra** (hidden / unlimited) | **Unlimited** | **Unlimited** (`0`) | **Unlimited** (`0`) | Internal plan | Subscription period | **Unlimited** |

When your paired/online agent limit is reached or the 7-day Free trial expires, `graft-console` rejects new connections with an upgrade prompt (without affecting local `agent.db` records, logs, or config). Transport-level `Mcp-Session-Id` and in-flight tool concurrency have no commercial cap by default; to inspect or close old sessions, use `list_sessions(status="active")`, `close_session`, or the console `/console/app` (`?tab=sessions`).

---

## 6. Troubleshooting

| Symptom | Resolution |
|---|---|
| `graft-agent ui` says Electron is not installed | Expected in CLI-only mode; to enable the GUI, run `pnpm install && pnpm run build` inside `desktop/`. |
| `graft-agent history` is empty | Run `graft-agent doctor` to verify the `agent.db` (and compat `operations.jsonl`) path; ensure `run` uses the same `--config`. |
| Logs consuming too much disk | Tune retention via `graft-agent config set --log-retention-days 3 --log-max-file-mb 5 --log-payload-mode metadata` (max 3 days), or run `graft-agent logs --clear` / `history --clear`. |
| `ui-api` returns `refusing non-loopback bind` | Security invariant: `ui-api` only binds to `127.0.0.1` or `localhost`. |
| `login` errors with `non-loopback http://` | Remote consoles must use `https://`; `http://` is permitted only for loopback demos. |
| Windows `sandbox_profiles_test` failures | Pull latest code (macOS SBPL paths are normalized consistently with POSIX `path.Clean`). |
| Linux `bwrap` builds rebuild Go/Bazel from scratch | Ensure `<data_dir>/cache/{gocache,golangci-lint,bazel/disk_cache}` exist as real (non-symlink) directories and `<data_dir>/cache/bazel/sandbox.bazelrc` is a regular file (auto-created by `EnsureLayout()`; see `docs/sandbox-maintenance.md` §6). |
| `run_recipe(runner="just")` cannot find an imported or parameterized recipe | Upgrade `graft-agent` (supports parameterized defaults, `@` quiet recipes, and bounded `import` / `import?` within the workspace or declared `ro_deps`); pass positional `args` without leading `-` flags or `key=value`. |

---

## 7. Local `stdio` Plugin Integration Testing with Antigravity (Optional)

You can use **Antigravity** as a fast local integration client to validate standalone MCP `stdio` plugins (such as `plugins/playwright`) for tool schemas and error boundaries before running final end-to-end verification in the target remote Web client (Antigravity and remote Web clients differ in OAuth callback hosts, instruction injection, and confirmation dialog granularity, so always verify once in the target Web client).

### 7.1 Direct Connection to `plugins/playwright` in `~/.gemini/config/mcp_config.json`

> **Windows Note**: Point directly to `node.exe` and the `.mjs` entrypoint rather than `.cmd` / `.bat` shims; write all diagnostic logs to `stderr` so `stdout` JSON-RPC framing stays clean.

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

On Windows, set `"command"` to `"node.exe"` and use an absolute path (for example `"C:/path/to/graft-client/plugins/playwright/server.mjs"`).

### 7.2 Verification Checklist

1. Run the plugin's own unit tests first (`cd plugins/playwright && npm test`) to confirm policy guardrails pass.
2. Confirm the tool list loads in Antigravity, invoke `navigate` against a local `http://127.0.0.1:<port>` test page, and verify `snapshot` / `screenshot` payload size (`<= 2 MiB`).
3. Negative check: verify restricted domains and cloud metadata endpoints (see `plugins/playwright/README.md`) are hard-blocked by policy.
4. Remove the temporary entry from `~/.gemini/config/mcp_config.json` after testing to avoid keeping a background browser child process alive.
