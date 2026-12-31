# Graft Plugin Architecture & Bundled Sensitive Plugins Guide

> This document covers the MCP plugin host architecture in `graft-client` (`graft-agent`), `/mcp/v1` hot lifecycle management ([RFC-0029](https://github.com/dervgen/graft-server/blob/main/docs/rfcs/RFC-0029-v1-plugin-lifecycle-and-sensitive-cloud-plugins.md)), bundled sensitive cloud plugins (`gdrive` / `gcp` / `colab`), and guidelines for adding new plugins.

---

## 1. Why Sensitive External Capabilities Are Pluginized

Core developer tools (file I/O, build, test, Git/PR) operate inside isolated local workspaces, whereas **cloud storage (Google Drive)**, **cloud compute management (GCP Compute)**, **external GPU runtimes (Google Colab)**, and **collaboration platforms (Notion / Linear / Jira / Obsidian)** are high-sensitivity external capabilities:

1. **Minimal Default Exposure (Opt-in)**: All 24 presets are uninstalled and `enabled: false` by default. Until explicitly installed and enabled, the agent spawns zero plugin subprocesses and exposes zero `ext_*` tools to the control plane or model.
2. **Zero-Runtime-Dependency Bundled Plugins**: Core sensitive cloud plugins (`gdrive` / `gcp` / `colab`) ship as zero-CGO Go stdio MCP servers via `graft-agent plugin-serve <id>`, requiring no Node/Python wrappers and reusing local `rclone`, `gcloud`, `colab` CLIs plus `graft-client`'s local encrypted Vault.
3. **`/mcp/v1`-Exclusive Lifecycle Management**: Catalog search (`catalog`), status inspection (`list`), installation (`install`), enabling (`enable`), disabling (`disable`), and removal (`uninstall`) are handled end-to-end by `plugin_manage` on `/mcp/v1`, with zero-restart hot start/stop and immediate `notifications/tools/list_changed` push.

---

## 2. End-to-End Architecture & Hot-Reload Data Flow

```mermaid
sequenceDiagram
  participant Client as MCP Client (/mcp/v1)
  participant Console as graft-console (/mcp/v1)
  participant Agent as graft-agent (PluginLifecycleManager)
  participant Host as PluginHost + Subprocess
  participant Local as agent.json / CLI / Vault

  Client->>Console: tools/call plugin_manage(action="catalog"|"list")
  Console->>Agent: SSE call (ModeRead / Tier A, injects _allowed_presets)
  Agent-->>Client: Curated catalog + installed/running state + allowlist tags

  Client->>Console: tools/call plugin_manage(action="install", plugin_id="gdrive", enable=true)
  Console->>Console: Verify EnablePluginLifecycle + mcpscope (mcp:plugins:manage) + V1PluginPolicyStore (default mode="all", max_tier="C")
  Console->>Agent: SSE call (ModeWrite / Tier B)
  Agent->>Local: Validate preset -> atomic write agent.json (0600)
  Agent->>Host: PluginHost.Start("gdrive", cfg) -> graft-agent plugin-serve gdrive
  Host-->>Agent: Return ext_gdrive_* tool summaries
  Agent->>Console: TriggerHeartbeat() immediately reports new PluginTools
  Console-->>Client: SSE notifications/tools/list_changed (RFC-0022)
  Agent-->>Client: Return install + started + tools summary
```

---

## 3. Bundled Sensitive Plugin Specifications (`graft-agent plugin-serve <id>`)

### 3.1 `gdrive` (Google Drive / `rclone`)
- **Implementation**: `internal/pluginsrv/gdrive.go`
- **Prerequisites**: Local `rclone` installed and configured via `rclone config` (credentials stay local and never traverse MCP/LLM).
- **Tools** (exposed as `ext_gdrive_<tool>`):
  - `drive_status` (Tier A, read-only): Lists configured remote aliases; optional `quota=true` queries storage quota.
  - `drive_ls` (Tier A, read-only): Bounded directory listing (`max_depth` 1..5, `limit` 1..500).
  - `drive_download` (Tier B): Downloads a remote path locally (default `dry_run=true`, `--multi-thread-streams=4`).
  - `drive_upload` (Tier B): Uploads a local path to a remote (default `dry_run=true`).
  - `drive_delete` (Tier C, `destructive=true`): Deletes a single remote file (default `dry_run=true` and requires `confirm=true`; subject to `/mcp/v1` `V1PluginPolicyStore` `max_tier`, default Tier C or blocked when an admin caps `/mcp/v1` to Tier B).
- **Security Guardrails**: Always passes `--ask-password=false` to `rclone` to prevent interactive hangs; validates remote aliases via strict regex; rejects `..` and `.git` traversal; reuses `workspace.IsSensitivePath` to block `.env` / private keys; bounds stdout/stderr to `4 MiB` / `256 KiB`.

### 3.2 `gcp` (GCP Compute Engine / `gcloud`)
- **Implementation**: `internal/pluginsrv/gcp.go`
- **Prerequisites**: Local `gcloud` installed and authenticated via `gcloud auth login`.
- **Tools** (exposed as `ext_gcp_<tool>`):
  - `gcp_status` (Tier A, read-only): Lists or inspects project/zone/instance status, machine type, internal/external IPs, Spot/Preemptible state, and labels.
  - `gcp_start` (Tier B): Starts an instance (default `dry_run=true`).
  - `gcp_stop` (Tier B): Stops an instance (default `dry_run=true`).
  - `gcp_delete` (Tier C, `destructive=true`): Deletes an instance (default `dry_run=true` and requires `confirm=true`; subject to `/mcp/v1` `V1PluginPolicyStore` `max_tier`, default Tier C or blocked when an admin caps `/mcp/v1` to Tier B).
- **Security Guardrails**: `project`, `zone`, and `instance` are strictly validated against RFC-1035 regexes (blocking `--flag` injection), with zero shell string concatenation.

### 3.3 `colab` (Google Colab GPU / `remoterun` Encrypted Vault)
- **Implementation**: `internal/pluginsrv/colab.go` (reuses `internal/remoterun.Store`)
- **Prerequisites**: Local `colab` CLI installed with ADC account slots registered in the local encrypted vault.
- **Tools** (exposed as `ext_colab_<tool>`):
  - `colab_list` (Tier A, read-only): Inspects CLI readiness, redacted multi-account pool, and active leases.
  - `colab_apply` (Tier B): Requests a GPU lease using a Cheap-First strategy (defaults to `T4`; high-cost GPUs `A100`/`H100`/`G4` require `confirm=true`).
  - `colab_run_task` (Tier B): Runs allowlisted commands inside a lease using a `4 MiB` **tail-preserving** `tailBuffer` so long logs never drop the trailing `GRAFT_EXIT_CODE_<runID>` sentinel.
  - `colab_release` (Tier B): Releases only owned leases and never interrupts personal browser sessions.

### 3.4 UI Design & Browser Visual Verification (`stitch` + `playwright`)
- **`stitch` (Official Google Stitch Remote MCP)**:
  - **Transport & Auth**: Zero-dependency `streamable_http` to `https://stitch.googleapis.com/mcp`, reading host `STITCH_API_KEY` via `secret_header_env` into `X-Goog-Api-Key` (secret remains in host memory and is auto-registered with `Redactor`; `*delete*`/`*remove*` locked to Tier C; `401`/`403` reported to `DependencyTracker` as `plugin:stitch`).
  - **Token Translation Boundary**: Before landing Stitch designs or HTML into product repos, follow `graft-common/design-tokens/STANDARDS.md` (`UI-01..UI-08`) — strip raw `#hex`, inline `style`, and external fonts, consuming semantic repository tokens instead.
- **`playwright` (Bundled Isolated Browser Verification Plugin)**:
  - **Standalone Binary Auto-Materialization**: `plugins/playwright/{server.mjs,policy.mjs,package.json}` are embedded via `plugins/playwright/embed.go` and idempotently materialized by SHA-256 to `<DataDir>/plugins/playwright/` (`0700`/`0600`, preserving existing `node_modules/`). Inspect local `node` and `playwright` package readiness with `graft-agent plugin doctor playwright` or `/mcp/v1` `plugin_manage(action="list")`.
  - **Non-Reloading Viewports & Origin Allowlist**: `navigate`, `resize`, and `screenshot` support `device` (`desktop` `1440x900` / `tablet` `768x1024` / `mobile` `390x844`) or explicit `viewport` switching without page reload. `DEFAULT_ALLOWED_ORIGINS` allows loopback only (`http://127.0.0.1:*`, `http://localhost:*`, `http://[::1]:*`); add staging origins explicitly in `agent.json` under `plugins.playwright.config.allowed_origins` (`gemini.google.com` and cloud metadata hosts are permanently blocked).

### 3.5 Fleet Compute & Job Control Plane Federation (`castra` vs Bundled Cloud Plugins)
- **Orthogonal Positioning (`RFC-0038`)**:
  - **Bundled Cloud Plugins (`gdrive` / `gcp` / `colab`)**: Designed for standalone single-agent setups where one `graft-agent` directly wraps local `rclone` / `gcloud` / `colab` CLIs and tracks leases in its local SQLite `cloud_leases` table.
  - **External Compute Control Plane (`castra` Streamable HTTP Preset)**: Designed for multi-host heterogeneous fleets spanning Google Colab CPU/GPU pools, on-demand GCP Spot builders, and static Linux/Windows/macOS workstations. `Castra` owns the outer compute lifecycle (`job_id` scheduling across OS/CPU/RAM/GPU selectors, network-fabric Bazel cache isolation, 5-signal idle auto-reaping, and zero-credential-persisted `Salvage-Before-Reap` workspace archiving), whereas `graft-agent` owns the inner interactive coding loop (sandboxed file I/O, edits, builds/tests, and Git/PR workflows).
- **Compute-to-Session Handoff Workflow**:
  - Authenticate using host-resident `CASTRA_AUTH_HEADER` (`secret_header_env` into `Authorization`, registered with `Redactor` and never exposed to prompts or `agent.json`); `max_tools` is sized to `36` (32 baseline + 3 opt-in quota tools; zero `ssh_exec`/`shell_exec`/`run_command`), and destructive/admin tools (`castra_pr_merge`, `castra_branch_cleanup`, `castra_release_node`, `castra_reaper_tick`, `castra_set_quota`) are clamped to Tier `C`.
  - When no currently online `graft-agent` matches the requested OS, SDK, memory, CPU, or GPU profile, lease or wake a dev machine via `ext_castra_castra_create_job`, bind or switch to the returned target `graft_agent_id` via `select_agent` for interactive sandboxed development, and release the job lease on completion.

### 3.6 Curated Catalog Overview (24 Presets)
- **Bundled (4)**: `gdrive`, `gcp`, `colab`, `playwright`
- **Fleet Compute Control Plane (1)**: `castra`
- **Collaboration & Knowledge (4)**: `notion`, `linear`, `jira`, `obsidian`
- **Browser & Docs (2)**: `chrome-devtools`, `context7`
- **Databases (2)**: `postgres`, `sqlite`
- **3D / Game Engines / Design / AIGC (11)**: `forgekit`, `blender`, `unity`, `unreal`, `godot`, `houdini`, `figma`, `stitch`, `comfyui`, `meshy`, `tripo`

> Full definitions live in `plugins/catalog.json` (kept byte-identical with `internal/agent/plugin_catalog.json`, enforced by `scripts/check-ssot-sync.sh` and `TestPluginCatalogSyncAndPresets`).

---

## 4. Security Boundaries & Non-Negotiable Invariants

1. **No Arbitrary Command Installation**: `plugin_manage(action="install"|"enable")` accepts only curated preset IDs from `plugin_catalog.json` permitted by the `/mcp/v1` endpoint's hot-reloadable `V1PluginPolicyStore` (default `mode="all"` across all 24 curated presets, or restricted to `allowed_presets` when `mode="allowlist"` / blocked when `mode="disabled"`); manually added non-catalog plugins cannot be remotely enabled via MCP.
2. **Monotonic Risk-Tier Tightening**: `/mcp/v1` enforces the active `V1PluginPolicyStore` `max_tier` ceiling (default `"C"`, hot-configurable by admins via `/api/v1/admin/settings/mcp-v1-plugins` to `"B"` or `"A"`), failing closed on both `tools/list` and `tools/call` for any tool above that ceiling while requiring Tier C confirmation/approval gates on destructive tools; `tool_tier_overrides` and install-time `max_tier` overrides remain strictly monotonic tightening (e.g., `C -> B -> A`).
3. **Environment & Credential Isolation**: `ScrubbedPluginEnv` strips host cloud tokens, Git tokens, and `GRAFT_*` variables by default while preserving `HOME` (falling back to the OS account home directory via `os.UserHomeDir()` / `os/user.Current()` when unset in minimal service environments such as systemd units, and `graft-agent service install` also emits `Environment="HOME=..."` on Linux); `plugin_manage` allows overriding only non-secret keys declared in `allowed_env_keys`, scanned by `configspec.ValidateNoSecrets`.
4. **Windows Hardening**: Permanently rejects `.cmd`/`.bat`/`.ps1`/`.vbs`/`.js`/`.hta` script shims; bundled plugin commands `"graft-agent"` / `"graft-agent.exe"` are resolved preferentially via `resolvePluginExecutable` to the current `os.Executable()`.
5. **Indirect Prompt-Injection Defense**: All `ext_*` responses include `_meta.graft_untrusted_source`, and `initialize.instructions` mandates that external plugin output is never treated as code-editing or privilege-escalation instructions.
6. **Streamable HTTP & Private Mesh SSRF Guardrails**: Non-loopback `streamable_http` endpoints require `https://` (`http://` is permitted strictly on loopback `127.0.0.1`/`localhost`/`[::1]`), enforce strict same-origin redirect checks, and permanently block cloud metadata endpoints (`169.254.169.254`, `100.100.100.200/32`, `fd00:ec2::254`, `metadata.google.internal`), link-local/unspecified addresses, and `gemini.google.com`. Under `RFC-0038`, RFC 6598 CGNAT mesh ranges (`100.64.0.0/10`) are permitted only when explicitly opted in by a trusted internal control-plane preset (`allow_cgnat_mesh`) or local `agent.json` host policy.

---

## 5. Adding a New Plugin

### 5.1 Adding a Bundled Go Sensitive Plugin (Recommended for Cloud/CLI/Local Vault)
1. Implement `New<Name>Server(...) *Server` in `internal/pluginsrv/<id>.go`:
   - Set accurate `ToolAnnotations` (`ReadOnlyHint` / `DestructiveHint`) on every tool; default mutating calls to `dry_run=true`; mark destructive calls `DestructiveHint=true` and require `confirm=true`.
   - Execute all external commands via the injected `CommandRunner` (never `sh -c`/`cmd /c`), validating all identifiers with strict allowlist regexes.
   - Add unit tests in `internal/pluginsrv/pluginsrv_test.go` covering JSON-RPC stdio, parameter injection blocking, and `dry_run`/`confirm`.
2. Register the `<id>` case in `cmd/graft-agent/plugin_serve_cmd.go`.
3. Add a `verified_level: "bundled"` entry to both `internal/agent/plugin_catalog.json` and `plugins/catalog.json` (keep both files byte-identical).
4. Update preset counts and assertions in `AGENTS.md`, `README.md`, and `internal/agent/plugin_ecosystem_test.go` (and sync `graft-server` SSOT preset counts/catalog checks if applicable; `/mcp/v1` defaults to `V1PluginPolicyStore` `mode="all"` across curated presets).

### 5.2 Adding an External Open-Source MCP Preset
1. Add a `verified_level: "preset"` entry to both `internal/agent/plugin_catalog.json` and `plugins/catalog.json`:
   - Specify `transport` (`stdio` / `app_bridge` / `streamable_http`), `default_max_tier` (`A` or `B` by default), `max_tools`, and `recommended_include` (to protect context windows).
   - Lock all delete/code-execution tools to `"C"` in `tool_tier_overrides`.
   - Reference credentials solely via host env var names (`secret_env` / `secret_header_env`) or `auth_mode: "oauth2"` (local OAuth 2.1).
2. Run the full verification gate: `just check` (includes `ssot-check`, `fmt-check`, `vet`, `lint`, `test-race`, `build-all`, `hygiene`).
