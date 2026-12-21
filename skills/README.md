# Antigravity Skills for `graft-client`

This directory contains ready-to-use skills for **Antigravity** so users can install, verify, and pair `graft-client` directly through an AI agent.

## Available Skills

| Skill | Path | Purpose |
|---|---|---|
| `graft-client-install` | [`graft-client-install/SKILL.md`](graft-client-install/SKILL.md) | Self-contained cross-platform install (`pwsh` / `bash`), CLI-only or Electron/Extension/Plugin setup, isolated `demo_mock_console.go` E2E verification, and `graft-server` pairing |

## How to Use in Antigravity

### Option 1: Install as a Reusable Skill

- **Windows (`pwsh`)**:
  ```powershell
  $dst = Join-Path $HOME ".agents\skills\graft-client-install"
  New-Item -ItemType Directory -Force -Path $dst | Out-Null
  Copy-Item -Force .\skills\graft-client-install\SKILL.md $dst\SKILL.md
  ```
- **macOS / Linux (`bash`)**:
  ```bash
  mkdir -p ~/.agents/skills/graft-client-install
  cp ./skills/graft-client-install/SKILL.md ~/.agents/skills/graft-client-install/SKILL.md
  ```

Then ask Antigravity:

> Install and verify `graft-client` using the `graft-client-install` skill (start with CLI-only and run the isolated local demo).

### Option 2: Direct One-Prompt Reference (No Copy Needed)

> Read `skills/graft-client-install/SKILL.md` in this repository and follow it to install `graft-client` and run the isolated demo.
