# graft-client

Open-core client components for **graft**:

- **`cmd/graft-agent/`** — Cross-platform outbound local executor (`linux`, `darwin`, `windows` × `amd64` / `arm64`, zero CGO, zero third-party Go runtime dependencies), including the loopback-only `ui-api` server for the desktop app.
- **`desktop/`** — Standalone Electron local configuration UI (**no `@dervgen/tecton-*` dependency**, hardened `contextIsolation` + `sandbox` + strict CSP `connect-src 'none'`) to manage memory/resource limits, allowed directory roots, and encrypted GitHub/GitLab credentials strictly on the user's machine.
- **`extensions/graft-web-plugin/`** — Zero-build Manifest V3 Chrome Side Panel companion extension for Gemini Web confirmation prompts and risk policies (zero RPC/fetch/XHR interception).
- **`protocol/`** — Open wire protocol specification (`contract.json`) and Go DTO / SSE helpers shared between `graft-client` and compatible control planes (`X-Graft-Protocol: 2026-12-21`).

## Quick Start

```bash
# Build graft-agent for your OS
go build ./cmd/graft-agent

# Pair with a compatible graft-server console
./graft-agent login --console https://graft.example.com --name my-laptop

# Run outbound tunnel (zero inbound ports required)
./graft-agent run

# Inspect local environment and sandbox tier
./graft-agent doctor

# Start the loopback-only local configuration API (used by desktop/)
printf '%s\n' "$(openssl rand -hex 24)" | ./graft-agent ui-api --config ~/.graft/agent.json --listen 127.0.0.1:0 --token-stdin
```

## Security Guarantees

1. **Outbound-Only**: `graft-agent` connects strictly outbound over HTTPS/443 (HTTP allowed on loopback only). The local `ui-api` enforces `127.0.0.1`/`localhost` binding and a bearer token (`>= 16` chars).
2. **Local-Only Core Security State**: Memory/tmpfs/disk/timeout limits (`ResourceConfig`), allowed directory roots (`AllowedRoots`), GitHub/GitLab PATs (`git-hosts.enc` + `git-hosts.key`, AES-256-GCM, `0600`), SSH keys, source code, and command logs stay strictly on your machine.
3. **Hardened Zero-Tecton Desktop UI**: `desktop/` runs with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `connect-src 'none'`, and an ephemeral bearer token passed over `stdin`.
4. **Local-First Redaction**: Output is scrubbed via `internal/telemetry.Redactor` before leaving the host.
5. **Honest Sandbox Tiers**: Advertises real OS containment (`linux_bwrap`, `windows_wsl2_bwrap`, `macos_seatbelt`, `windows_appcontainer_job`, `windows_job_restricted`, `unsandboxed_trusted`).
6. **Zero RPC Interception**: `extensions/graft-web-plugin` never patches `fetch`/`XHR` or reads Gemini Web cookies/CDP/WebChannel.

## Verification

```bash
# Go protocol & agent tests
go test -count=1 ./protocol/... ./internal/agent/...

# Cross-platform zero-CGO builds
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent

# Electron desktop security & zero-Tecton guard
node desktop/test/check-no-tecton.mjs

# Extension tests (Node 22+)
node --test extensions/graft-web-plugin/test/*.test.mjs
bash scripts/check-oss-hygiene.sh
```

## Current Status & Roadmap

- **Implemented**: `protocol/contract.json` + tests, `graft-agent` CLI + `ui-api`, AES-256-GCM GitHub/GitLab vault (`githosts.go`), `ResourceConfig` + `AllowedRoots`, `desktop/` Electron UI scaffold & hardening check, `pathguard.go` + `sandbox_profiles.go`, and `graft-web-plugin` console client (`background/console-client.js`).
- **Next**: Wire `pathguard.go`, `sandbox_profiles.go`, and `ResourceConfig.MaxMemoryMB` into OS-level command execution, add `project add` / `daemon install`, install `desktop/` npm dependencies for full `tsc`/`vite` packaging, and add the Monitor tab + pairing UI to `graft-web-plugin`.

## License

Apache-2.0 — see [LICENSE](LICENSE).
