# Agent Guidelines — graft-client

> **Project**: `github.com/dervgen/graft-client` — Apache-2.0 open-core client suite for **graft**: cross-platform outbound executor (`graft-agent` CLI), optional zero-Tecton Electron desktop UI (`desktop/`), optional Chrome MV3 Side Panel (`extensions/graft-web-plugin/`), optional MCP stdio plugins (`plugins/`), and Antigravity installation skill (`skills/`).

## 1. Design Philosophy & Open-Core Boundaries

- **CLI-First, Zero-CGO Core**: `cmd/graft-agent` builds with `CGO_ENABLED=0` across `linux`/`darwin`/`windows` × `amd64`/`arm64` using pure Go SQLite (`modernc.org/sqlite`). Never require Node.js or Electron for core CLI pairing, execution, configuration, audit history, or logs.
- **Outbound-Only & Local-First Privacy**: `graft-agent` opens outbound HTTPS (`SSE + POST`) tunnels to `graft-console` (HTTP permitted strictly on loopback for local demos). `agent.json`, `agent.token`, `git-hosts.enc`, SSH keys, source code, `agent.db`, and `agent.log` stay 100% on the developer machine.
- **Apache-2.0 OSS Hygiene**: Never commit internal server IPs, private module imports (`github.com/sautille-stroke/*`), real tokens/PATs, private keys, or proprietary test fixtures. Always run `bash scripts/check-oss-hygiene.sh` (included in `just check`).
- **Zero-Tecton Desktop UI**: `desktop/` must remain free of `@dervgen/tecton-*` dependencies (enforced by `desktop/test/check-no-tecton.mjs`).
- **Zero RPC Interception in Chrome Extension**: `extensions/graft-web-plugin/` must never hook `fetch`/`XHR`, read Gemini Web cookies, CDP, GraphQL, or WebChannel.

## 2. Architecture & Package Layout

| Path | Responsibility |
|---|---|
| `cmd/graft-agent/` | Sole Go CLI binary (`main.go` + modular `cmd_{auth,config,daemon_worker,diag,history_logs,ui_service,update}.go`, `action_cli.go`, `plugin_cmd.go`, `plugin_serve_cmd.go`, `proposals_cmd.go`, `rtc_cli.go`, `sandbox_cli.go`, `workdir_cli.go`): `login`/`pair` (`--open`/`--token-stdin`/`--auth-key-file`/`--ephemeral`/`--offline-gc-seconds`), `auth rotate`, `logout`, `run`, `daemon`, `service` (`install`/`uninstall`/`status`/`start`/`stop`), `status` (`--verify`), `doctor`, `netcheck`, `bugreport`, `update`, `config`, `rtc` (`status`/`reject`), `sandbox` (`status`/`list`/`cleanup`/`delete`/`pin`/`unpin`/`extend-ttl`/`limits`/`trash`), `history`, `logs`, `action` (`list`/`inspect`/`trust`/`revoke`/`validate`), `plugin`, `plugin-serve` (`gdrive`/`gcp`/`colab`), `ui`, `ui-api`, `version` |
| `internal/agent/` | Outbound SSE+POST tunnel client (Ping Watchdog, Jitter/Reset backoff, fatal auth/quota fast-fail, `netmon`, Captive Portal detection, `EventHello`/`EventTaskKill`/`EventRTCSignal`, policy pull + `policy.json`), WebRTC DataChannel viewer (`rtc_viewer.go`, `graft-tasks-v1`, hot-reloadable `allow_remote_view`, 16–48 KiB bounded chunk framing, `ev_<seq>` live event chunking, owner `clear_operations`/`clear_logs`, local `remote_view_start`/`remote_view_end` audit, zero-CGO resource snapshot), Device Code & Auth-Key onboarding (`PairingManager`, `TunnelManager`, `OpenBrowser`, `LogoutAgent`, `VerifyAgentToken`), dual-token rotation, `HealthTracker`, `netcheck`/`bugreport`, Ed25519 fail-closed self-updater, single-process `daemon` (`SO_PEERCRED` Unix socket / `FILE_FLAG_OVERLAPPED` current-user-SID Windows Named Pipe, logout stop & re-pair hot-restart + `last_error`), OS user-service generator (`systemd`/`launchd`/`schtasks`), SQLite WAL audit & lease store (`migrations/0001_init.sql`, `0002_call_attribution.sql`, `0003_cloud_leases.sql`; 9 tables), `git-hosts.enc` vault & split `github_bridge{,_mirror,_api}.go`, zero-CGO hardware & platform SDK label probing (`hardware.go`: `graft.somlab.top/sdk-{xcode,android,flutter,msbuild}`), ordered permission rules, `PluginHost`, `PluginLifecycleManager` (live `/mcp/v1` `plugin_manage` hot-reload), `plugin_catalog.json`, `LocalAPI` server, and host-side runtime bridges |
| `internal/pluginsrv/` | Zero-dependency bundled Go MCP stdio plugin servers (`gdrive` via `rclone`, `gcp` via `gcloud`, `colab` via local encrypted `remoterun.Store`), bounded stdout/stderr buffers, strict input regex/path guards, dry-run-first writes, and Tier C destructive annotations (see [docs/plugins.md](docs/plugins.md)) |
| `internal/tools/` | 54-tool local executor (`os.OpenRoot`, `read_file`, `inspect_file`, `edit_file`, `search_text`, `git_inspect`, `git_manage`, `package_publish` incl. RFC-0035 two-stage OS/App Store ecosystems `appstore`/`testflight`/`macos_notarize`/`google_play`/`msstore`/`winget`/`homebrew` with streaming SHA-256 in `package_publish_apps.go`, RFC-0026 `create_workdir`/`add_worktree`/`remove_worktree`/`delete_workdir`/`prune_workdirs`, `sandbox_manage`, semantic exec `run_tests`/`run_check`/`format_code`/`build_project`/`run_recipe`/`manage_deps`/`run_custom` incl. `xcodebuild`/`msbuild`/`flutter`/`tauri` in `dev_actions_platforms.go`, RFC-0030 `list_actions`/`run_action`, `task_status`/`task_cancel`, `workspace_notes`, `github_*` incl. Actions/Search/Issue/PR Manage/Review/Release, `init_workspace_env`, `dev_env`, `ssh_*` incl. `ssh_run_task`, `colab_*` incl. `colab_run_task`, `fleet_*`, `review_ledger`; legacy `run_command`/`ssh_exec`/`colab_exec` gated off by default), Linux `bwrap` sandbox args, command profiles (incl. `apple`, `android`, `windows-native`), and SSOT checks |
| `internal/devenv/` | Managed toolchain installer (SHA-256 + bounded archive extraction), `.bazelrc.user` initialization, isolated lockfile prewarm, and layered cache GC |
| `internal/remoterun/` | Remote SSH target execution (pinned `known_hosts` + DNS IP pinning + staging atomic sync) and Google Colab lease/pool runner (`GRAFT_EXIT_CODE_<runID>` sentinel) + unified SQLite `cloud_leases` reaper |
| `desktop/` | Optional hardened Electron + React 19 local GUI (IPC -> loopback `graft-agent ui-api` with stdin Bearer token; strict CSP `connect-src 'none'`) |
| `extensions/graft-web-plugin/` | Optional zero-build Chrome MV3 Side Panel & Antigravity 3-Pane Workbench (`v0.3.0`, `Review`/`Ask`/`Auto`/`Turbo`, 74 active static tools [54 agent + 7 connector + 13 config] + dynamic `ext_*` + 3 legacy guards, opt-in Port-scoped Console Bridge, E2E WebRTC `graft-tasks-v1` inspector via `/api/v1/plugin/rtc/*` blind signaling, Markdown/code Split Reader, non-blocking Floating Toast & `rejectedLatch`, bilingual `zh-CN`/`en`; architecture: [docs/web-plugin-architecture.md](docs/web-plugin-architecture.md)) |
| `plugins/` | `catalog.json` (24 open-source MCP presets, default disabled; incl. bundled `gdrive`/`gcp`/`colab`/`playwright` and remote `stitch`/`castra`) + bundled optional `plugins/playwright/` stdio plugin (`embed.go` auto-materialized into `<DataDir>/plugins/playwright`; design guide: [docs/plugins.md](docs/plugins.md)) |
| `scripts/` | `demo_mock_console.go` (loopback-only zero-server E2E demo), `sign_release.go` (offline Ed25519 keygen/sign/verify for `UpdateManifest`), and `check-oss-hygiene.sh` |
| `skills/` | Antigravity skill `graft-client-install/SKILL.md` for direct guided installation and verification |

### Shared Dependency
- Shared stdlib-only primitives come from `github.com/dervgen/graft-common` (`v0.17.0`): `configspec`, `mcpscope`, `nodelabels`, `protocol`, `toolspec`, `workspace` (with generic primitives such as `redact`, `clock`, `atomicfile`, `httpx`, `deviceauth` in `github.com/dervgen/solum/core`). Do not copy those packages back into `internal/`.

### Current Runtime Truth (Verify Before Editing Docs)
- **Host Bridges (`internal/agent/bridges.go` `DefaultWiredBridges`)**: All 7 runtime bridges (`HasForker`, `HasGitHub`, `HasInitEnv`, `HasRemoteRunner`, `HasFleetStore`, `HasFleetSync`, `HasReviews`) are wired. `graft-agent doctor` reports `wired_bridges=7/7` dynamically and degrades `HasForker`/`HasGitHub`/`HasFleetSync` when `git` is missing or `git-hosts.enc` fails to open. Never reintroduce fake stubs for unimplemented features.
- **Honest Sandbox Tier (`internal/agent/executor.go` `DetectDefaultSandboxTier`)**: Reports `linux_bwrap` **only** on Linux when `bwrap` is available; macOS, Windows, and Linux without `bwrap` honestly report `unsandboxed_trusted` until native Seatbelt/JobObject runners are wired into execution (`sandbox_profiles.go` provides helper builders only).
- **Local Audit Store**: Primary audit store is `<DataDir>/logs/agent.db` (SQLite WAL, `secure_delete(ON)`, `0600`), idempotently backfilling legacy `operations.jsonl` on startup; runtime logs live in `<DataDir>/logs/agent.log`.

## 3. Non-Negotiable Security Invariants

1. **Loopback-Only `ui-api` & Non-Loopback HTTPS**: `graft-agent ui-api` refuses non-loopback bind addresses and enforces a `>= 16`-byte stdin Bearer token. `graft-agent login` refuses non-loopback `http://` console URLs.
2. **Double-Sided Redaction**: Scrub parameters, `argv`, previews, and logs through `solum/core/redact.Redactor` before disk persistence and stdout emission.
3. **Hardened Electron Desktop**: Maintain `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, CSP `connect-src 'none'`, and zero Tecton imports.
4. **Plugin Least-Privilege & SSRF Guardrails**: All presets default to `enabled: false`; `tool_tier_overrides` may only tighten risk tiers; `env` forbids overriding system/loader/`GRAFT_*`/cloud/Git keys; `secret_env` / `secret_header_env` reference host env var names only and auto-redact values `>= 8` bytes; `streamable_http` enforces HTTPS for non-loopback, same-origin redirects (`<= 3`), and permanent blocklisting of metadata IPs, `gemini.google.com`, `bard.google.com`, and `oauth-redirect*.googleusercontent.com`; Windows rejects `.cmd`/`.bat`/`.ps1`/`.vbs`/`.js`/`.hta` shims.
5. **Protocol & Catalog Parity**: Keep `internal/agent/plugin_catalog.json` byte-identical with `plugins/catalog.json`; consume wire-protocol DTOs and tool specs directly from `github.com/dervgen/graft-common/protocol` and `github.com/dervgen/graft-common/toolspec` (zero local copies); keep `desktop/src/components/DaemonControls.tsx` health warning codes synced with `graft-common/protocol/health.go`; keep `extensions/graft-web-plugin/shared/tools.js` passing `validate.mjs`.
6. **Daemon IPC & OS Service Safety**: Unix sockets enforce `0600` (with `SO_PEERCRED` peer UID equality on Linux); Windows Named Pipes enforce current-user SID DACL, `PIPE_REJECT_REMOTE_CLIENTS`, and `FILE_FLAG_OVERLAPPED` full-duplex I/O; Linux `systemd --user` units intentionally omit `NoNewPrivileges=true` and `PrivateTmp=true` to stay compatible with setuid `bwrap` and `/tmp` workspaces.
7. **Self-Updater Fail-Closed**: `DefaultUpdatePubKeys` in `internal/agent/updater.go` stays empty in source; release builds inject real Ed25519 public keys via `just release` (`GRAFT_UPDATE_PUBKEYS` -> `-ldflags`) and sign manifests offline via `scripts/sign_release.go`. Never commit private keys.
8. **UI Standards & Design Token SSOT**: Follow [docs/ui-standards.md](docs/ui-standards.md) (synced with [`graft-common/design-tokens/STANDARDS.md`](https://github.com/dervgen/graft-common/blob/main/design-tokens/STANDARDS.md)). Never hand-edit `desktop/src/tokens.generated.css` or `extensions/graft-web-plugin/sidepanel/tokens.generated.css` (generated from `graft-common/design-tokens/tokens.json`); keep Desktop default palette `"indigo"` with zero undefined CSS classes (`css-classes.test.mjs`), and keep `tokens.generated.css` linked before `panel.css` with zero fractional px / inline styles.

## 4. Verification Gates

```bash
just check            # ssot-check, fmt-check, vet, lint, test-race, build-all, hygiene
just check-all        # full polyglot gate: check + desktop-check + ext-check + playwright-test
just desktop-check    # desktop pnpm frozen install, lint, typecheck, check-no-tecton, css-classes, design-tokens, build, test
just ext-check        # Chrome MV3 unit tests (incl. design-tokens) + validate.mjs drift check
just playwright-test  # plugins/playwright policy & server tests
```

## 5. Git Worktree & PR Workflow

- Never push directly to `main`; use isolated `git worktree` branches following `branch -> PR -> review -> merge`.
- Conventional Commits & PR titles: `<type>(<scope>): <desc> [<model-tag>]` (no leading `[PLAN-xxxx]` prefix before `<type>`).
- PR body line 1: `> **Operated by**: \`<model-tag>\``.
- Maintain UTF-8 without BOM + `LF` line endings across all files.
