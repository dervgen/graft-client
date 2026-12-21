# graft-client

Open-core client components for **graft**:

- **`cmd/graft-agent/`** — Cross-platform outbound local executor (`linux`, `darwin`, `windows` × `amd64` / `arm64`, zero CGO, zero third-party Go runtime dependencies).
- **`extensions/graft-web-plugin/`** — Zero-build Manifest V3 Chrome Side Panel companion extension for Gemini Web confirmation prompts and risk policies (zero RPC/fetch/XHR interception).
- **`protocol/`** — Open wire protocol specification (`contract.json`) and Go DTO / SSE helpers shared between `graft-client` and compatible control planes.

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
```

## Security Guarantees

1. **Outbound-Only**: `graft-agent` connects strictly outbound over HTTPS/443 (HTTP allowed on loopback only).
2. **Local Secrets**: GitHub PATs, SSH private keys, and cloud credentials stay on your machine.
3. **Local-First Redaction**: Output is scrubbed via `internal/telemetry.Redactor` before leaving the host.
4. **Honest Sandbox Tiers**: Advertises real OS containment (`linux_bwrap`, `windows_wsl2_bwrap`, `macos_seatbelt`, `windows_appcontainer_job`, `windows_job_restricted`, `unsandboxed_trusted`).
5. **Zero RPC Interception**: `extensions/graft-web-plugin` never patches `fetch`/`XHR` or reads Gemini Web cookies/CDP/WebChannel.

## Verification

```bash
# Go protocol & agent tests
go test -count=1 ./protocol/... ./internal/agent/...

# Cross-platform zero-CGO builds
GOOS=linux   GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=darwin  GOARCH=arm64 CGO_ENABLED=0 go build ./cmd/graft-agent
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./cmd/graft-agent

# Extension tests (Node 22+)
node --test extensions/graft-web-plugin/test/*.test.mjs
bash scripts/check-oss-hygiene.sh
```

## License

Apache-2.0 — see [LICENSE](LICENSE).
