# graft-agent Desktop Configuration UI (Electron, Zero-Tecton)

Lightweight, Apache-2.0 Electron settings app bundled with `graft-agent`. Deliberately uses plain React 19 + CSS variables (no `@dervgen/tecton-*` dependencies) so external contributors can build it standalone.

## Features
- **Overview**: Local agent status, OS/`sandbox_tier`, pairing ID, and `graft-console` URL.
- **Memory & Resources**: Max memory per command (MB), sandbox `tmpfs` (MB), workspace disk quota (GB), concurrent execution slots, command timeout, and local permission ceiling (`read` / `write` / `exec`).
- **Directory Access**: Native folder picker for `allowed_roots` hard ceiling and mounted projects (`clone` isolated vs `direct` live checkout).
- **GitHub / GitLab**: Multi-instance credential manager (`github.com`, GitHub Enterprise, `gitlab.com`, self-hosted GitLab). Tokens are encrypted locally in `git-hosts.enc` (AES-256-GCM) via `graft-agent ui-api` on loopback `127.0.0.1` — never sent to `graft-server`.

## Development

```bash
# Build graft-agent binary first into ../bin/graft-agent (or set GRAFT_AGENT_BIN)
cd desktop
pnpm install
pnpm run check   # Zero-Tecton & Electron security gate
pnpm run build   # Build renderer (Vite) + Electron main/preload
pnpm start       # Launch desktop window
```
