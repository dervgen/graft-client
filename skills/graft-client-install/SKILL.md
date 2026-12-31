---
name: graft-client-install
description: Install, configure, verify, and optionally pair graft-client (graft-agent CLI, optional Electron desktop UI, optional Chrome MV3 side panel, and optional MCP plugins) directly on Windows (pwsh), macOS, or Linux. Use when the user asks to install graft-client, set up graft-agent, run the local mock demo, pair with a graft-server console, or add graft-client MCP plugins.
---

# Install & Verify `graft-client` (Self-Contained Antigravity Skill)

Follow this procedure to install and verify `graft-client` cleanly and safely on **Windows (`pwsh`)**, **macOS**, or **Linux (`bash`)**. This skill is self-contained and works even when copied standalone to `~/.agents/skills/graft-client-install/SKILL.md`.

## Safety Rules (Always Follow)

1. **Default to isolated verification**: When testing or running the demo (`scripts/demo_mock_console.go`), always use a temporary directory (`--config <tmp>/agent.json` + isolated `data_dir` and `token_file`). **Never** overwrite or delete the user's existing `~/.graft-agent` or `%APPDATA%\graft-agent` configuration without explicit consent.
2. **Respect platform shells & encoding**: On Windows, use **PowerShell 7 (`pwsh`)** (not `cmd.exe` or PowerShell 5.1) and write JSON/config files in UTF-8 without BOM + LF. On macOS/Linux, use `bash`.
3. **Never leak tokens**: Never echo real `gagt1_*` device tokens, GitHub/GitLab PATs, or `ui-api` Bearer tokens into persistent logs, commits, or summaries.
4. **Loopback only for demo & `ui-api`**: `scripts/demo_mock_console.go` and `graft-agent ui-api` must bind strictly to `127.0.0.1` / `localhost`. Remote pairing (`graft-agent login`) requires `https://`.
5. **Confirm before pairing to a real server**: Ask the user for the exact `--console https://...` URL and machine `--name` before pairing against a live `graft-server`. Never auto-install optional components (Electron, Chrome extension, Playwright Chromium) unless the user requested them or confirms.

---

## Step 1: Detect Environment & Repository Path

Run in the `graft-client` repository root (if not yet cloned, clone `https://github.com/dervgen/graft-client.git` into a user-chosen path):

- **Windows (`pwsh`)**:
  ```powershell
  go version
  git --version
  node -v 2>$null; pnpm -v 2>$null
  ```
- **macOS / Linux (`bash`)**:
  ```bash
  go version
  git --version
  command -v rg bwrap node pnpm || true
  ```

Requirements:
- **Required for CLI**: `Go 1.27.4+` (runtime binary is zero-CGO, zero external dependencies) and `git`.
- **Optional**: `Node.js 22+` and `pnpm 10+` (only for `desktop/` Electron UI); `Chrome 114+` (only for `extensions/graft-web-plugin`); `Node.js` + Playwright Chromium (only for `plugins/playwright`).
- **Linux sandbox**: `bwrap` (`bubblewrap`) enables `sandbox_tier=linux_bwrap`. On macOS, Windows, or Linux without `bwrap`, `graft-agent doctor` honestly reports `sandbox_tier=unsandboxed_trusted`. Managed Go/Bazel build caches (`<data_dir>/cache/{gocache,golangci-lint,bazel/disk_cache}`) are mounted read-write (`--bind`) only when present as real non-symlink directories (falling back to ephemeral `/tmp/*` otherwise), and `<data_dir>/cache/bazel/sandbox.bazelrc` is auto-generated on layout initialization and mounted read-only at `/etc/bazel.bazelrc`.

If `Go` is missing or older than `1.27.4`, stop and report the exact missing prerequisite and install link (`https://go.dev/dl/`) — do not silently install system packages.

---

## Step 2: Install `graft-agent` CLI (Mode A — Required Base)

> Full bilingual guide: `https://graft.somlab.top/install.html`.

### Option A1: Prebuilt `v1.20.4` Binary (Recommended — Zero Go Needed)

- **macOS (`bash`, auto-detects `arm64` / `amd64`)**:
  ```bash
  ARCH=$([ "$(uname -m)" = "arm64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.20.4-darwin-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.4/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.4/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | shasum -a 256 -c -
  tar -xzf "${PKG}"
  xattr -d com.apple.quarantine ./graft-agent 2>/dev/null || true
  install -d ~/.local/bin && install -m 0755 ./graft-agent ~/.local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Linux (`bash`, auto-detects `amd64` / `arm64`)**:
  ```bash
  ARCH=$([ "$(uname -m)" = "aarch64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.20.4-linux-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.4/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.4/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | sha256sum -c -
  tar -xzf "${PKG}"
  sudo install -m 0755 ./graft-agent /usr/local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Windows (`pwsh`, auto-detects `amd64` / `ARM64`)**:
  ```powershell
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
  $pkg  = "graft-agent-1.20.4-windows-$arch.zip"
  $base = "https://graft.somlab.top/downloads/v1.20.4"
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

For persistent background operation after pairing, run `graft-agent service install` (on headless Linux servers, run `sudo loginctl enable-linger "$USER"` first). Release `daemon`/`service` builds enable Ed25519-signed auto-updates by default (`stable` channel, 6h check interval, idle drain, automatic rollback; opt out via `graft-agent config set --auto-update notify|off` or `GRAFT_AUTO_UPDATE=off`). Use `graft-agent service status`, `graft-agent netcheck`, `graft-agent auth rotate`, and `graft-agent update --status` / `--check` for ongoing operations.

### Option A2: Build from Source (`Go 1.27.4+`)

- **Windows (`pwsh`)**:
  ```powershell
  New-Item -ItemType Directory -Force -Path .\bin | Out-Null
  $env:CGO_ENABLED = "0"
  go build -trimpath -o .\bin\graft-agent.exe .\cmd\graft-agent
  .\bin\graft-agent.exe version
  .\bin\graft-agent.exe doctor
  ```
- **macOS / Linux (`bash`)**:
  ```bash
  mkdir -p ./bin
  CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent
  ./bin/graft-agent version
  ./bin/graft-agent doctor
  ```

Expected key `doctor` fields:
- `sandbox_tier=linux_bwrap` (Linux with `bwrap`) or `sandbox_tier=unsandboxed_trusted` (macOS / Windows / Linux without `bwrap`)
- `wired_bridges=7/7 (...)` (when `git` is installed and `git-hosts.enc` is healthy, `unwired_capabilities=none`)
- `audit_db=.../agent.db`, `operations_file=.../operations.jsonl`, `log_file=.../agent.log`
- `electron_ui=not installed (CLI-only mode fully supported)` (normal in CLI-only mode)

Optional user-PATH install (only if the user wants global `graft-agent` command access):
- **macOS / Linux**: `install -d ~/.local/bin && install -m 0755 ./bin/graft-agent ~/.local/bin/graft-agent`
- **Windows (`pwsh`)**: copy `.\bin\graft-agent.exe` into a user bin directory already in `$env:PATH` (e.g., `$env:LOCALAPPDATA\Programs\graft-agent\`) and report the exact path.

Verify core unit tests before moving on:
```bash
go test -count=1 ./internal/tools/... ./internal/agent/...
```

---

## Step 3: Optional Components (Only If Requested)

### Mode B: Optional Electron Desktop UI (`desktop/`)

```bash
cd desktop
pnpm install --frozen-lockfile
# Note: pnpm v10 may skip install scripts; if Electron binary is missing, run:
# node node_modules/electron/install.js
pnpm run typecheck
pnpm run check     # Expect: desktop-check OK: zero Tecton, hardened Electron + CSP verified.
pnpm run build     # Outputs dist/ and dist-electron/
cd ..
```

Re-run `graft-agent doctor` and confirm `electron_ui=ready (...)`. Launch later with `graft-agent ui` (supports `--config <path>` and `GRAFT_AGENT_BIN`).

### Mode C: Optional Chrome MV3 Side Panel (`extensions/graft-web-plugin/`)

1. Run quick validation (if Node `22+` is available):
   ```bash
   node --test extensions/graft-web-plugin/test/*.test.mjs
   node extensions/graft-web-plugin/test/validate.mjs
   ```
2. Instruct the user to load it in Chrome (`114+`):
   - Open `chrome://extensions` → enable **Developer mode**.
   - Click **Load unpacked** and select `<repo>/extensions/graft-web-plugin`.
   - Refresh open `https://gemini.google.com` tabs and open the Side Panel.

### Mode D: Optional MCP Plugin Presets (`plugins/catalog.json`)

Plugins are **disabled by default** and opt-in per host:
```bash
./bin/graft-agent plugin catalog
./bin/graft-agent plugin list
# Example (bundled Playwright stdio plugin; requires Node + Chromium):
# cd plugins/playwright && npm install playwright && npx playwright install chromium && npm test && cd ../..
# ./bin/graft-agent plugin add playwright
# ./bin/graft-agent plugin enable playwright
# ./bin/graft-agent plugin doctor playwright
```

**Windows note**: Point stdio plugins directly at `node.exe` / `python.exe` / `uvx.exe` and the JS/Python entrypoint; avoid `.cmd` / `.bat` / `.ps1` shims (blocked by `PluginHost`).

---

## Step 4: Verify Installation

Choose **4A (Isolated Local Demo — default when no server URL is provided)** or **4B (Pair with Real `graft-server`)**.

### 4A: Isolated Local End-to-End Demo (No Server Required)

If port `18790` is already in use, pick another free loopback port (e.g. `18791`).

#### Windows (`pwsh`)

```powershell
$port     = 18790
$demoRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("graft-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0,8))
New-Item -ItemType Directory -Force -Path $demoRoot | Out-Null
$demoCfg  = Join-Path $demoRoot "agent.json"
$demoData = Join-Path $demoRoot "data"
$demoTok  = Join-Path $demoRoot "agent.token"
$bin      = Resolve-Path ".\bin\graft-agent.exe"

$demoJson = @{
  agent_name = "demo-local-agent"
  data_dir   = $demoData
  token_file = $demoTok
  max_mode   = "read"
} | ConvertTo-Json
[System.IO.File]::WriteAllText($demoCfg, $demoJson, [System.Text.UTF8Encoding]::new($false))

& $bin config set --config $demoCfg --max-memory-mb 2048 --log-level info --log-retention-days 14 --log-payload-mode preview
& $bin config show --config $demoCfg

$mockBin  = Join-Path $demoRoot "demo_mock_console.exe"
go build -o $mockBin ./scripts/demo_mock_console.go
if ($LASTEXITCODE -ne 0) { throw "build demo_mock_console failed" }
$mockLog  = Join-Path $demoRoot "mock.log"
$mockProc = Start-Process -FilePath $mockBin -ArgumentList "--listen","127.0.0.1:$port","--auto-approve" -RedirectStandardOutput $mockLog -PassThru -NoNewWindow
for ($i = 0; $i -lt 20; $i++) {
  if ((Test-Path $mockLog) -and ((Get-Content $mockLog -Raw -ErrorAction SilentlyContinue) -match "READY ")) { break }
  Start-Sleep -Milliseconds 100
}
Get-Content $mockLog

& $bin login --config $demoCfg --console "http://127.0.0.1:$port" --name demo-local-agent
$agentProc = Start-Process -FilePath $bin -ArgumentList "run","--config",$demoCfg -PassThru -NoNewWindow
$mockProc.WaitForExit(15000) | Out-Null
Start-Sleep -Milliseconds 500
if (-not $agentProc.HasExited) { Stop-Process -Id $agentProc.Id -Force }
if (-not $mockProc.HasExited)  { Stop-Process -Id $mockProc.Id  -Force }
$agentProc.WaitForExit() | Out-Null
$mockProc.WaitForExit()  | Out-Null

& $bin status  --config $demoCfg --json
& $bin history --config $demoCfg --limit 20
& $bin logs    --config $demoCfg --lines 50

# Redaction check against agent.db, optional operations.jsonl, and agent.log
$sentinel = "gagt1_demo_local_token_not_for_production"
foreach ($f in @("logs\agent.db", "logs\operations.jsonl", "logs\agent.log")) {
  $fp = Join-Path $demoData $f
  if (Test-Path $fp) {
    $hit = [System.Text.Encoding]::UTF8.GetString([System.IO.File]::ReadAllBytes($fp)).Contains($sentinel)
    if ($hit) { throw "REDACTION FAILED: sentinel leaked in $fp" }
  }
}

# Verify loopback ui-api (200 with Bearer, 401 without)
$tokBytes = New-Object byte[] 24
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($tokBytes)
$rng.Dispose()
$uiTok = [System.BitConverter]::ToString($tokBytes).Replace("-", "").ToLowerInvariant()
$psi = [System.Diagnostics.ProcessStartInfo]::new($bin, "ui-api --config `"$demoCfg`" --listen 127.0.0.1:0 --token-stdin")
$psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.UseShellExecute = $false
$uiProc = [System.Diagnostics.Process]::Start($psi)
try {
  $uiProc.StandardInput.WriteLine($uiTok); $uiProc.StandardInput.Close()
  $addr = ($uiProc.StandardOutput.ReadLine() | ConvertFrom-Json).addr
  $hdr  = @{ Authorization = "Bearer $uiTok" }
  foreach ($ep in @("/local/v1/status", "/local/v1/operations", "/local/v1/logs")) {
    $r = Invoke-WebRequest -Uri "http://$addr$ep" -Headers $hdr
    Write-Output "$ep -> $($r.StatusCode)"
  }
  try {
    Invoke-WebRequest -Uri "http://$addr/local/v1/status" | Out-Null
    throw "Expected 401 without Bearer token"
  } catch {
    Write-Output "/local/v1/status (unauth) -> $($_.Exception.Response.StatusCode.value__)"
  }
} finally {
  if (-not $uiProc.HasExited) { $uiProc.Kill() }
}

# Cleanup (skip only if user wants to inspect via `graft-agent ui --config $demoCfg`)
Remove-Item -Recurse -Force $demoRoot
```

#### macOS / Linux (`bash`)

```bash
set -euo pipefail
PORT=18790
DEMO_ROOT="$(mktemp -d -t graft-demo-XXXXXX)"
DEMO_CFG="${DEMO_ROOT}/agent.json"
DEMO_DATA="${DEMO_ROOT}/data"
BIN="./bin/graft-agent"

cat > "${DEMO_CFG}" <<EOF
{
  "agent_name": "demo-local-agent",
  "data_dir": "${DEMO_DATA}",
  "token_file": "${DEMO_ROOT}/agent.token",
  "max_mode": "read"
}
EOF
"${BIN}" config set --config "${DEMO_CFG}" --max-memory-mb 2048 --log-level info --log-retention-days 14 --log-payload-mode preview
"${BIN}" config show --config "${DEMO_CFG}"

MOCK_BIN="${DEMO_ROOT}/demo_mock_console"
go build -o "${MOCK_BIN}" ./scripts/demo_mock_console.go
"${MOCK_BIN}" --listen "127.0.0.1:${PORT}" --auto-approve > "${DEMO_ROOT}/mock.log" 2>&1 &
MOCK_PID=$!
trap 'kill "${AGENT_PID:-}" "${MOCK_PID:-}" "${UI_PID:-}" 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do
  grep -q '^READY ' "${DEMO_ROOT}/mock.log" 2>/dev/null && break
  sleep 0.1
done
cat "${DEMO_ROOT}/mock.log"

"${BIN}" login --config "${DEMO_CFG}" --console "http://127.0.0.1:${PORT}" --name demo-local-agent
"${BIN}" run --config "${DEMO_CFG}" > "${DEMO_ROOT}/agent.out" 2>&1 &
AGENT_PID=$!
wait "${MOCK_PID}" || true
sleep 1
kill "${AGENT_PID}" 2>/dev/null || true
wait "${AGENT_PID}" 2>/dev/null || true

"${BIN}" status  --config "${DEMO_CFG}" --json
"${BIN}" history --config "${DEMO_CFG}" --limit 20
"${BIN}" logs    --config "${DEMO_CFG}" --lines 50

# Redaction check against agent.db, optional operations.jsonl, and agent.log
SENTINEL="gagt1_demo_local_token_not_for_production"
for rel in logs/agent.db logs/operations.jsonl logs/agent.log; do
  if [[ -f "${DEMO_DATA}/${rel}" ]] && LC_ALL=C grep -qa "${SENTINEL}" "${DEMO_DATA}/${rel}"; then
    echo "REDACTION FAILED: sentinel leaked in ${rel}" >&2
    exit 1
  fi
done

# Verify loopback ui-api (200 with Bearer, 401 without)
UI_TOK="$(openssl rand -hex 24)"
mkfifo "${DEMO_ROOT}/ui.in" "${DEMO_ROOT}/ui.out"
"${BIN}" ui-api --config "${DEMO_CFG}" --listen 127.0.0.1:0 --token-stdin < "${DEMO_ROOT}/ui.in" > "${DEMO_ROOT}/ui.out" &
UI_PID=$!
printf '%s\n' "${UI_TOK}" > "${DEMO_ROOT}/ui.in"
UI_ADDR="$(head -n 1 "${DEMO_ROOT}/ui.out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["addr"])')"
for ep in /local/v1/status /local/v1/operations /local/v1/logs; do
  code="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${UI_TOK}" "http://${UI_ADDR}${ep}")"
  test "${code}" = "200" || { echo "FAIL: ${ep} returned ${code}" >&2; exit 1; }
  echo "${ep} -> ${code}"
done
unauth_code="$(curl -sS -o /dev/null -w '%{http_code}' "http://${UI_ADDR}/local/v1/status")"
test "${unauth_code}" = "401" || { echo "FAIL: unauth status returned ${unauth_code}" >&2; exit 1; }
echo "/local/v1/status (unauth) -> ${unauth_code}"
kill "${UI_PID}" 2>/dev/null || true
wait "${UI_PID}" 2>/dev/null || true

# Cleanup (skip only if user wants to inspect via `graft-agent ui --config "${DEMO_CFG}"`)
rm -rf "${DEMO_ROOT}"
```

Expected acceptance criteria:
- `mock.log` contains `PAIR_APPROVED`, `AGENT_CONNECTED`, `RESULT call_id=call_0000000000000001`, `RESULT call_id=call_0000000000000002`, and `DEMO_COMPLETE results=2`.
- `status --json` shows `"paired": true` and `operations_count >= 5`.
- `history` shows `tool_call:list_workspaces` (`completed`) and `tool_call:list_files` (`error`).
- Zero plaintext sentinel token in `agent.db`, `operations.jsonl`, or `agent.log`.
- `ui-api` returns `200` with Bearer token and `401` without it.

### 4B: Pair with a Real `graft-server`

Only after the user supplies `--console https://<host>` and optional `--name <label>`:
```bash
./bin/graft-agent login --console https://<your-graft-server> --name <machine-label>
```
1. Show the user the printed Device Code (`XXXX-XXXX`) and verification URL (`https://<your-graft-server>/console/pair?code=XXXX-XXXX`).
2. Wait for the user to approve the device in the web portal (after signing in).
3. Once paired, confirm `./bin/graft-agent status --json` shows `"paired": true`.
4. Start `./bin/graft-agent run` (or tell the user the exact command to keep running) and show how to monitor via `./bin/graft-agent logs --follow` and `./bin/graft-agent history`.

---

## Step 5: Report Results

Provide a concise summary table containing:
- OS/arch, Go version, optional Node/pnpm status, `sandbox_tier`, and `wired_bridges`
- Installed binary path & `graft-agent version` output
- Test/validation results (`go test`, optional `desktop` check, `validate.mjs`, demo & redaction checks, `ui-api` `200`/`401`)
- Active config/data/logs paths (or confirmation that the temp demo dir was cleaned up)
- Next step (how to pair with `graft-server`, start `graft-agent run`, or launch `graft-agent ui`)

## Quick Troubleshooting

| Symptom | Fix |
|---|---|
| `graft-agent ui` says Electron is not installed | Expected in CLI-only mode. Run Step 3 Mode B only if the user wants the GUI. |
| `login` fails with `non-loopback http://` | Remote consoles must use `https://`; `http://` is allowed only on loopback (`127.0.0.1`/`localhost`). |
| `ui-api` fails with `refusing non-loopback bind` | Expected security guardrail; always pass `--listen 127.0.0.1:0`. |
| `sandbox_tier=unsandboxed_trusted` | Expected on macOS/Windows or Linux without `bwrap`. Install `bubblewrap` on Linux for `linux_bwrap`. |
| `unwired_capabilities` non-empty in `doctor` | Verify `git` is installed in `PATH` and `git-hosts.enc` (if present) can be decrypted cleanly. |
| Demo port `18790` already in use | Change `$port` / `PORT` to another free loopback port (e.g. `18791`). |
| Plugin blocked on Windows | Avoid `.cmd`/`.bat`/`.ps1` shims; point directly to `node.exe` / `python.exe` / `uvx.exe` and the entrypoint script. |
| Linux `bwrap` skips persistent `GOCACHE` / `BAZEL_DISK_CACHE` | Writable cache mounts reject symlinks and missing paths (falling back to `/tmp/*`); ensure `<data_dir>/cache/{gocache,golangci-lint,bazel/disk_cache}` are real directories and `<data_dir>/cache/bazel/sandbox.bazelrc` is a regular file. |
