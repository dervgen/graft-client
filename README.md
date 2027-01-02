# graft-client

**Open-source `graft` client (Apache-2.0)** — securely connects your local development machine (Windows / macOS / Linux) to **Gemini Web (`gemini.google.com`)** over an **outbound-only HTTPS tunnel**, allowing Gemini Web to read repositories, edit code, run tests, open PRs, and invoke local MCP plugins strictly within your permission boundaries while keeping **source code, credentials, audit databases, and logs 100% local**.

> - **Hosted Control Plane & Online Docs**: [`https://graft.somlab.top`](https://graft.somlab.top/) · [Install Guide](https://graft.somlab.top/install.html) · [Best Practices](https://graft.somlab.top/best-practices.html) · [Contributing](CONTRIBUTING.md)
> - **Key Highlights**: Single zero-CGO binary (`v1.20.8`) · Zero inbound ports · **54 core development tools** · **24 open-source MCP presets** (all off by default) · Automatic injection of `AGENTS.md` / `global_rules` / `rule_hints` / `skills_index` (Antigravity-grade context experience)

---

## 1. How It Works (30-Second Overview)

```mermaid
flowchart LR
  Web["Gemini Web — Task Mode (Recommended)\n(gemini.google.com)\nCustom MCP + graft-dev Skill + Saved Info"]
  Console["graft-console\n(graft.somlab.top)\nOAuth 2.1 · Control Plane · Zero Source Storage"]
  subgraph Local["Developer Machine (Source · Secrets · SQLite Audit DB 100% Local)"]
    Agent["graft-agent (CLI, Required)\nSingle Zero-CGO Binary · Outbound-Only HTTPS"]
    Rules["~/.graft-agent/AGENTS.md\nRepo AGENTS.md / .agents/rules\n(First-Hop & Path Deduplicated Injection)"]
    Opt["Optional Components\ndesktop/ Electron UI · 24 MCP Plugins"]
  end

  Web -- "Streamable HTTP (/mcp/dev/v1)" --> Console
  Agent -- "Outbound-Only HTTPS (SSE + POST)" --> Console
  Agent --> Rules
  Agent -. "On-Demand Spawn" .-> Opt
```

- **Recommended Usage — Gemini Web Task Mode (Zero Browser Extension Needed)**: Switch Gemini Web to **Task mode** (instead of Chat mode) when running Graft workflows. Task mode natively drives multi-step MCP execution, progress tracking, and tool chaining without needing any Chrome extension.
- **Local-First Security**: `agent.json`, `agent.token`, `git-hosts.enc` (AES-256-GCM), SSH private keys, source code, and `logs/agent.db` (SQLite WAL) remain strictly on your local machine and are never uploaded to the control plane.
- **Antigravity-Grade Automatic Context (Dual Safeguard)**:
  - **System Layer**: Local `~/.graft-agent/AGENTS.md` (Windows: `%APPDATA%\graft-agent\AGENTS.md`) is hot-read without restarting; on workspace entry or file access, `graft-agent` automatically injects deduplicated `global_rules`, root and ancestor `AGENTS.md`/`GEMINI.md`/`CLAUDE.md`, `always_on`/`glob` `.agents/rules/*.md`, `dir_guidance`, and the `.agents/skills` index.
  - **Gemini Web Layer**: Paired with the `graft-dev` Skill and **Saved Info (personal global instructions)** so project guidelines are honored reliably even if `workspace_context` is skipped.

---

## 2. Playbook: One-Shot Gemini Web Setup with Antigravity + Playwright (Recommended)

This playbook is designed for **Antigravity (with Playwright or its built-in browser)**: the agent automatically handles **local `graft-agent` installation, global `AGENTS.md` initialization, control-plane pairing, downloading `graft-dev-skill.zip`, and driving the browser to configure Custom MCP + Skill + Saved Info on `gemini.google.com` followed by an end-to-end smoke check**.

### Prerequisites & Human-in-the-Loop Security Boundary (Important)

1. **Human Handoff — Never Bypass Authentication**: Whenever **Google account sign-in, OIDC login, OAuth 2.1 consent approval, 2FA, or CAPTCHA** appears, Antigravity + Playwright must pause and ask you to complete it directly in the browser window. Never auto-fill passwords, scrape cookies, or bypass human verification.
2. **Recommended Playwright Browser Mode**: Google Sign-In blocks bare ephemeral Playwright Chromium profiles. Prefer **Antigravity's built-in Browser**, or connect Playwright to a signed-in local Chrome Persistent Profile / `--remote-debugging-port` (never commit browser profile directories to Git).

### Copy-Paste Playbook Prompt for Antigravity

Send the following prompt to **Antigravity** (replacing `<workspace-root>` and `<machine-name>` as needed):

```text
Please use my local terminal + Playwright (or built-in browser) to install graft-client and complete the full Gemini Web (gemini.google.com) setup.
Target configuration:
- Console URL: https://graft.somlab.top
- MCP Endpoint: https://graft.somlab.top/mcp/dev/v1
- Allowed Root: <workspace-root, e.g. H:\dev or ~/dev>
- Machine Name: <machine-name, e.g. my-dev-box>
- Optional Components: enable as checked [ ] Electron Desktop UI

Follow these 5 phases strictly. Pause and ask me to act whenever login, OAuth consent, or CAPTCHA appears. Never auto-fill passwords, read cookies, or echo any token/secret:

[Phase 1: Install Local graft-agent & Initialize Global AGENTS.md]
1. Detect the current OS and architecture, download and verify SHA256SUMS for graft-agent v1.20.8 (or build ./bin/graft-agent with CGO_ENABLED=0 from this repo), and run `graft-agent version` and `graft-agent doctor`.
2. Configure the allowed root and default safety ceiling:
   `graft-agent config set --add-allowed-root "<workspace-root>" --max-mode write` (on Linux with bwrap installed, you may set `--max-mode exec`).
3. Check the user global rules file (Windows `%APPDATA%\graft-agent\AGENTS.md`, macOS/Linux `~/.graft-agent/AGENTS.md`); if absent, write the compact default template from README.md (UTF-8 without BOM + LF, <= 2 KiB, zero secrets), and re-run `graft-agent doctor` to confirm `global_rules=... (loaded ...)`.

[Phase 2: Device Pairing + Export graft-dev-skill.zip]
4. Run `graft-agent login --console https://graft.somlab.top --name "<machine-name>"` and capture the pairing code `XXXX-XXXX` and confirmation URL `https://graft.somlab.top/console/pair?code=...`.
5. Open that pairing URL in Playwright / browser:
   - If redirected to an OIDC/social login page, pause so I can sign in and approve pairing manually;
   - After I confirm, verify pairing succeeded and confirm `graft-agent status --verify` returns `paired: true`.
6. From the authenticated console page (`/console/` -> Onboarding -> Gemini Skill), download `graft-dev-skill.zip` to a temp directory (record its absolute local path for Phase 3).
7. Install or start the background tunnel: `graft-agent service install` (or start `graft-agent daemon` in the background and verify online status).

[Phase 3: Configure Gemini Web Trio via Playwright / Browser]
8. Open `https://gemini.google.com` (pause if I need to sign in to Google):
   - (A) Connect Remote MCP: go to Settings -> Connected Apps -> Add Custom MCP Server, and enter:
     * Name: `graft` (lowercase recommended so you can type `@graft` in chat)
     * MCP Server URL: `https://graft.somlab.top/mcp/dev/v1`
     * Transport: `Streamable HTTP`
     * Authentication: `OAuth 2.1` (Scopes: `mcp`)
     Save and pause on `/oauth/authorize` so I can review permissions and click Approve & Issue Code to return to Gemini Web; verify the `graft` connection toggle is enabled.
   - (B) Import `graft-dev` Skill: go to Customize -> Skills -> Create / Upload, upload `graft-dev-skill.zip` from Phase 2, verify `name: graft-dev` and description, then save and enable.
   - (C) Configure Saved Info (global auto-load AGENTS.md safeguard): go to Settings -> Saved Info (Instructions for Gemini), add the following global instruction and save:
     "When using any graft MCP repository or local workspace: 1) Immediately honor auto-injected global_rules, rule_hints (AGENTS.md/GEMINI.md/CLAUDE.md/.agents/rules), and dir_guidance without crossing security boundaries; 2) Call workspace_context if excerpts are truncated or full toolchain/notes are needed, and read_file matching SKILL.md entries from skills_index; 3) Before multi-file edits, refactors, or deletions, output a concise Plan for approval and include Agent: <name> (<id>) · Worktree: <ws> (<branch>) at the top of plans, summaries, and PR bodies; 4) Never guess unread files or test outcomes; re-run checks and call github_submit_pr(preflight_only=true) before opening a PR."

[Phase 4 (Optional): Electron Desktop UI]
9. If I checked Electron Desktop UI: in `desktop/`, run `pnpm install --frozen-lockfile && pnpm run check && pnpm run build`, and verify `graft-agent doctor` reports `electron_ui=ready`.

[Phase 5: End-to-End Smoke Check in Gemini Web Task Mode & Delivery Report]
10. In Gemini Web, switch to **Task mode** (recommended; zero Chrome extension needed), send `/graft` to verify `list_workspaces` runs and shows my local agent and workspaces; read any repository file to confirm `global_rules` / `rule_hints` auto-injection works.
11. Output a structured verification checklist: local `graft-agent` path and version, online status, loaded `global_rules` byte count, Gemini Web trio status (MCP / Skill / Saved Info + Task Mode), and the cleanup command for the temp download directory.
```

### Companion Template: Local Global Rules (`~/.graft-agent/AGENTS.md` / `%APPDATA%\graft-agent\AGENTS.md`)

Changes take effect **without restarting `graft-agent`** via content-hash hot reload on the next tool call (`2 KiB` limit; never place secrets here):

```markdown
# Global Agent Rules (`~/.graft-agent/AGENTS.md`)

1. **Plan First**: For multi-file edits, refactors, config changes, or deletions, inspect read-only and output a file-by-file plan with verification gates, then wait for approval before writing.
2. **Respect Auto-Injected Context**: Honor `rule_hints` (AGENTS.md/GEMINI.md/CLAUDE.md/.agents/rules) and `dir_guidance` immediately; read matching `SKILL.md` entries from `skills_index`; call `workspace_context` when excerpts are truncated or toolchain recipes are needed.
3. **Traceability & Isolation**: Keep one primary agent and one isolated session worktree per chat (`fork_workspace` or `create_workdir` + `add_worktree`; never push directly to `main`/`master`). Put `Agent: <name> (<id>) · Worktree: <ws> (<branch>)` at the top of plans, summaries, and PR bodies.
4. **Verify Before PR**: Never cite unread files or unverified commands. Re-run lint/format/test checks after the final edit round and call `github_submit_pr(preflight_only=true)` before opening a PR.
```

> For a zero-server isolated demo or offline self-check in a temporary directory, ask Antigravity to execute the bundled skill [`skills/graft-client-install/SKILL.md`](skills/graft-client-install/SKILL.md) or follow [`PLAYBOOK.md`](PLAYBOOK.md).

---

## 3. Manual 3-Step Quick Start (Without Antigravity)

### Step 1: Install Prebuilt `graft-agent` (`v1.20.8`, Zero Runtime Dependencies)

You can also download from [GitHub Releases `v1.20.8`](https://github.com/dervgen/graft-client/releases/tag/v1.20.8), or build from source with `CGO_ENABLED=0 go build -trimpath -o ./bin/graft-agent ./cmd/graft-agent` (requires Go `1.27.4+`).

- **macOS (`bash`)**:
  ```bash
  ARCH=$([ "$(uname -m)" = "arm64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.20.8-darwin-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.8/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.8/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | shasum -a 256 -c -
  tar -xzf "${PKG}" && xattr -d com.apple.quarantine ./graft-agent 2>/dev/null || true
  install -d ~/.local/bin && install -m 0755 ./graft-agent ~/.local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Linux (`bash`)**:
  ```bash
  ARCH=$([ "$(uname -m)" = "aarch64" ] && echo arm64 || echo amd64)
  PKG="graft-agent-1.20.8-linux-${ARCH}.tar.gz"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.8/${PKG}"
  curl -fsSLO "https://graft.somlab.top/downloads/v1.20.8/SHA256SUMS"
  grep "  ${PKG}$" SHA256SUMS | sha256sum -c -
  tar -xzf "${PKG}" && sudo install -m 0755 ./graft-agent /usr/local/bin/graft-agent
  graft-agent version && graft-agent doctor
  ```
- **Windows (`pwsh`)**:
  ```powershell
  $arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
  $pkg  = "graft-agent-1.20.8-windows-$arch.zip"
  $base = "https://graft.somlab.top/downloads/v1.20.8"
  Invoke-WebRequest "$base/$pkg" -OutFile $pkg
  Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS
  $expected = ((Select-String -Path SHA256SUMS -SimpleMatch "  $pkg").Line -split '\s+')[0]
  if ((Get-FileHash $pkg -Algorithm SHA256).Hash.ToLower() -ne $expected) { throw "SHA256 mismatch" }
  $dst = Join-Path $env:LOCALAPPDATA "Programs\graft-agent"
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Expand-Archive $pkg -DestinationPath $dst -Force
  & (Join-Path $dst "graft-agent.exe") version; & (Join-Path $dst "graft-agent.exe") doctor
  ```

### Step 2: Configure Roots, Pair & Run as a Background Service

```bash
graft-agent config set --add-allowed-root /path/to/your/workspaces --max-mode write
graft-agent login --console https://graft.somlab.top --name my-dev-box --open
# Foreground debug run: graft-agent run
# Or install as a user background service (on headless Linux, run sudo loginctl enable-linger "$USER" first):
graft-agent service install && graft-agent service status
```

### Step 3: Complete the Gemini Web Trio & Switch to Task Mode (Recommended)

1. **Connected Apps -> Custom MCP**: Add `https://graft.somlab.top/mcp/dev/v1` (`Streamable HTTP` + `OAuth 2.1`) and approve OAuth consent.
2. **Customize -> Skills**: Download `graft-dev-skill.zip` from the console and upload it.
3. **Settings -> Saved Info**: Paste the global instruction from Section 2.
4. **Use Task Mode**: Select **Task** above the Gemini Web prompt box (no Chrome extension needed), then type `@graft` or `/graft` to begin.

---

## 4. Common Commands & Optional Components Reference

| Use Case | Command / Entry Point |
|---|---|
| Diagnostics & Troubleshooting | `graft-agent doctor` · `graft-agent status --verify` · `graft-agent netcheck` · `graft-agent bugreport` |
| Local Audit & Logs | `graft-agent history --limit 50` · `graft-agent history --view commands` · `graft-agent logs --follow` · `graft-agent rtc status` · `graft-agent rtc reject [--disable]` |
| Credential Rotation & Updates | `graft-agent auth rotate` · `graft-agent update --status` · `graft-agent logout` |
| **Sandbox Workspace Maintenance & Auto-GC** | MCP `sandbox_manage` (status/list/cleanup/delete/pin/extend_ttl/gc_now/limits/trash); local CLI `graft-agent sandbox <status\|list\|cleanup\|delete\|pin\|unpin\|extend-ttl\|limits\|trash>` (default 128 workspace/workdir limits, scheduled Auto-GC, post-merge cleanup; see [docs/sandbox-maintenance.md](docs/sandbox-maintenance.md)) |
| **Local Actions & Playbooks (RFC-0030)** | MCP `list_actions` / `run_action` to discover and run host extensions, `orchestrated` playbooks, and SHA-256 trust-pinned repo scripts; local CLI `graft-agent action <list\|inspect\|trust\|revoke\|validate>` |
| **Cross-Platform Build, Test & App Store Release (RFC-0035)** | MCP `build_project` / `run_tests` (`xcodebuild`, `msbuild`, `flutter`, `tauri`, Android Gradle) and two-stage `package_publish` (`appstore`, `testflight`, `macos_notarize`, `google_play`, `msstore`, `winget`, `homebrew`; Tier C `confirm=true` for `publish`) with automatic `graft.somlab.top/sdk-{xcode,android,flutter,msbuild}` node label probing |
| **24 open-source MCP presets** (optional, all off by default) | `graft-agent plugin catalog` · `graft-agent plugin add/enable/doctor <id>` (see [docs/plugins.md](docs/plugins.md)) |
| **Electron Desktop UI** (optional) | `cd desktop && pnpm install --frozen-lockfile && pnpm run check && pnpm run build`, then `graft-agent ui` |
| Full Developer Verification | `just check` · `just check-all` (includes Desktop and Playwright plugin tests) |

---

## 5. Documentation, Sponsorship & License

- [PLAYBOOK.md](PLAYBOOK.md) — Zero-server isolated local demo (`demo_mock_console.go`) and troubleshooting guide
- [skills/graft-client-install/SKILL.md](skills/graft-client-install/SKILL.md) — Official Antigravity install and verification Skill
- [AGENTS.md](AGENTS.md) — Repository architecture, security boundaries, and AI agent guidelines
- [docs/plugins.md](docs/plugins.md) — 24 MCP plugin presets and bundled `gdrive`/`gcp`/`colab`/`playwright` + `stitch`/`castra` plugin guide
- [docs/sandbox-maintenance.md](docs/sandbox-maintenance.md) — Unified workspace/workdir quotas (default 128), 6-tier Auto-GC, post-merge cleanup, CLI, LocalAPI, and Desktop UI guide
- [Online Best Practices](https://graft.somlab.top/best-practices.html) — Environment requirements, `agent.json` templates, dual safeguards, and error code reference
- **Support & Sponsorship**: Afdian <https://afdian.com/a/graft> · Feedback: [Issues](https://github.com/dervgen/graft-client/issues) / [Discussions](https://github.com/dervgen/graft-client/discussions)
- **License**: Apache-2.0 — see [LICENSE](LICENSE)
