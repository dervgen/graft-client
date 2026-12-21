---
name: graft-client-install
description: Install, configure, verify, and optionally pair graft-client (graft-agent CLI, optional Electron desktop UI, optional Chrome MV3 side panel, and optional MCP plugins) directly on Windows (pwsh), macOS, or Linux. Use when the user asks to install graft-client, set up graft-agent, run the local mock demo, pair with a graft-server console, or add graft-client MCP plugins.
---

# Install & Verify `graft-client` (Antigravity Skill)

Follow this procedure to install and verify `graft-client` cleanly and safely on **Windows (`pwsh`)**, **macOS**, or **Linux (`bash`)**.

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
- **Required for CLI**: `Go 1.27.4+` (runtime binary is zero-CGO, zero external dependencies).
- **Optional**: `Node.js 22+` and `pnpm 10+` (only for `desktop/` Electron UI); `Chrome 114+` (only for `extensions/graft-web-plugin`); `Node.js` + Playwright Chromium (only for `plugins/playwright`).
- **Linux sandbox**: `bwrap` (`bubblewrap`) enables `sandbox_tier=linux_bwrap`. On macOS, Windows, or Linux without `bwrap`, `graft-agent doctor` honestly reports `sandbox_tier=unsandboxed_trusted`.

If `Go` is missing or older than `1.27`, stop and report the exact missing prerequisite and install link (`https://go.dev/dl/`) — do not silently install system packages.

---

## Step 2: Build & Install `graft-agent` CLI (Mode A — Required Base)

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

Optional user-PATH install (only if the user wants global `graft-agent` command access):
- **macOS / Linux**: `install -d ~/.local/bin && install -m 0755 ./bin/graft-agent ~/.local/bin/graft-agent`
- **Windows (`pwsh`)**: copy `.\bin\graft-agent.exe` into a user bin directory already in `$env:PATH` (e.g., `$env:LOCALAPPDATA\Programs\graft-agent\`) and report the exact path.

Verify core unit tests before moving on:
```bash
go test -count=1 ./protocol/... ./internal/agent/...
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

1. Run quick validation (if Node is available):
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
# cd plugins/playwright && npm install playwright && npx playwright install chromium && npm test
# ./bin/graft-agent plugin add playwright
# ./bin/graft-agent plugin enable playwright
# ./bin/graft-agent plugin doctor playwright
```

**Windows note**: Point stdio plugins directly at `node.exe` / `python.exe` / `uvx.exe` and the JS/Python entrypoint; avoid `.cmd` / `.bat` / `.ps1` shims (blocked by `PluginHost`).

---

## Step 4: Verify Installation

Choose **4A (Isolated Local Demo — default when no server URL is provided)** or **4B (Pair with Real `graft-server`)**.

### 4A: Isolated Local End-to-End Demo (No Server Required)

Run the exact isolated steps in [`PLAYBOOK.md` §4](../../PLAYBOOK.md) using `scripts/demo_mock_console.go` bound to `127.0.0.1:18790` with `--auto-approve`:
1. Create a temp directory with isolated `agent.json`, `data_dir`, and `token_file`.
2. Run `graft-agent config set --config <demoCfg> --max-memory-mb 2048 --log-level info --log-retention-days 14 --log-payload-mode preview` and `config show`.
3. Start `go run ./scripts/demo_mock_console.go --listen 127.0.0.1:18790 --auto-approve` in the background (redirect stdout to `<demoRoot>/mock.log`).
4. Run `graft-agent login --config <demoCfg> --console http://127.0.0.1:18790 --name demo-local-agent`.
5. Run `graft-agent run --config <demoCfg>` until the mock prints `DEMO_COMPLETE results=2`, then stop background processes.
6. Verify:
   - `graft-agent status --config <demoCfg> --json` shows `paired: true` and `operations_count >= 5`.
   - `graft-agent history --config <demoCfg> --limit 20` shows `list_workspaces` (`completed`) and `list_files` (`error`).
   - `graft-agent logs --config <demoCfg> --lines 50` shows structured redacted logs.
   - Verify the demo token string `gagt1_demo_local_token_not_for_production` does **not** appear in `agent.db` (or `operations.jsonl`) or `agent.log`.
   - Start `graft-agent ui-api --config <demoCfg> --listen 127.0.0.1:0 --token-stdin` with a random 24-byte hex Bearer token; confirm `/local/v1/status`, `/local/v1/operations`, `/local/v1/logs` return `200` with Bearer and `401` without it, then terminate `ui-api`.
7. Remove `<demoRoot>` when finished (or ask the user first if they want to inspect it with `graft-agent ui --config <demoCfg>`).

### 4B: Pair with a Real `graft-server`

Only after the user supplies `--console https://<host>` and optional `--name <label>`:
```bash
./bin/graft-agent login --console https://<your-graft-server> --name <machine-label>
```
1. Show the user the printed Device Code (`XXXX-XXXX`) and verification URL (`https://<your-graft-server>/console/pair?code=XXXX-XXXX`).
2. Wait for the user to approve the device in the web portal (after signing in).
3. Once paired, confirm `./bin/graft-agent status --json` shows `"paired": true`.
4. Start `./bin/graft-agent run` (or tell the user the exact command to keep running as a foreground/background process) and show how to monitor via `./bin/graft-agent logs --follow` and `./bin/graft-agent history`.

---

## Step 5: Report Results

Provide a concise summary table containing:
- OS/arch, Go version, optional Node/pnpm status, and `sandbox_tier`
- Installed binary path & `graft-agent version` output
- Test/validation results (`go test`, optional `desktop` check, `validate.mjs`, demo checks)
- Active config/data/logs paths (or confirmation that the temp demo dir was cleaned up)
- Next step (how to pair with `graft-server`, start `graft-agent run`, or launch `graft-agent ui`)

## Quick Troubleshooting

| Symptom | Fix |
|---|---|
| `graft-agent ui` says Electron is not installed | Expected in CLI-only mode. Run Step 3 Mode B only if the user wants the GUI. |
| `login` fails with `non-loopback http://` | Remote consoles must use `https://`; `http://` is allowed only on loopback (`127.0.0.1`/`localhost`). |
| `ui-api` fails with `refusing non-loopback bind` | Expected security guardrail; always pass `--listen 127.0.0.1:0`. |
| `sandbox_tier=unsandboxed_trusted` | Expected on macOS/Windows or Linux without `bwrap`. Install `bubblewrap` on Linux for `linux_bwrap`. |
| Plugin blocked on Windows | Avoid `.cmd`/`.bat`/`.ps1` shims; point directly to `node.exe` / `python.exe` / `uvx.exe` and the entrypoint script. |
