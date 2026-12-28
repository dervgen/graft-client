# graft-agent Desktop Configuration UI (Electron, Zero-Tecton)

Optional, lightweight Apache-2.0 Electron companion app for `graft-agent`.
**`graft-agent` CLI works completely standalone without installing this desktop app.**
Deliberately uses plain React 19 + CSS variables (no `@dervgen/tecton-*` dependencies) so external contributors can build it standalone.

## Features
- **Daemon Attachment**: Automatically attaches to a running `graft-agent daemon` via loopback HTTP, Unix domain socket (`0600` + `SO_PEERCRED`), or Windows Named Pipe (`\\.\pipe\graft-agent-*`), falling back to spawning a supervised loopback `graft-agent ui-api` subprocess.
- **Security Hardening**: Enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, strict CSP (`style-src 'self'`, `connect-src 'none'`, `object-src 'none'`), IPC `senderFrame` origin checks, `AbortSignal.timeout(15_000)` on local requests, and disables `VITE_DEV_SERVER_URL` in packaged builds (dev mode requires canonical loopback HTTP).
- **Overview**: Local agent status, OS/`sandbox_tier`, **Account & Tunnel Session** card (Device Code browser pairing and re-pairing with copy code / open in browser / cancel, optional `gkey1_*` pre-auth key login, standalone Connect/Disconnect tunnel supervision, Rotate Token, `auth_required`/`quota_exceeded` error banner with `last_error`/`tunnel_error`, and confirmed Sign Out / Unpair), **WebRTC Remote Task Viewing** card (live viewer counter, `allow_remote_view` toggle, and one-click `Disconnect Viewers` via `/local/v1/rtc/reject`), `graft-console` URL (enforces HTTPS or loopback HTTP), local operation/log counters, and logs directory path (`agent.db`, `operations.jsonl`, `agent.log`).
- **Activity & Logs**: Inspect, filter, auto-refresh, expand redacted details (`call_id`, `session_id`, `argv_preview`, `args_preview`, `result_preview`, `accessed_paths`), and clear local SQLite WAL audit DB (`agent.db`, backfilling legacy `operations.jsonl`) & `agent.log` (mirrors `graft-agent history` and `graft-agent logs`).
- **Resources & Logging**: Max memory per command (MB), sandbox `tmpfs` (MB), workspace disk quota (GB), concurrent execution slots, command timeout, local permission ceiling (`read` / `write` / `exec`), plus log level, payload mode (`metadata` / `preview` / `full`), retention days, and rotation file size.
- **Directory Access**: Native folder picker for `allowed_roots` hard ceiling and mounted projects (`clone` isolated vs `direct` live checkout).
- **GitHub / GitLab**: Multi-instance credential manager (`github.com`, GitHub Enterprise, `gitlab.com`, self-hosted GitLab). Tokens are encrypted locally in `git-hosts.enc` (AES-256-GCM) via `graft-agent ui-api` on loopback `127.0.0.1` — never sent to `graft-server`.

## Environment Variables
- `GRAFT_AGENT_BIN`: Explicit path to `graft-agent` binary (fallback: `../bin/graft-agent(.exe)` → `PATH`).
- `GRAFT_AGENT_CONFIG`: Optional path to a specific `agent.json` (useful for isolated demos).

## Development

```bash
# Build graft-agent binary first into ../bin/graft-agent (or set GRAFT_AGENT_BIN)
cd desktop
pnpm install
pnpm run check   # Zero-Tecton & Electron security gate
pnpm run build   # Build renderer (Vite) + Electron main/preload
pnpm start       # Launch desktop window (or run `graft-agent ui`)
# Or run full desktop CI gate from repo root:
# just desktop-check
```
