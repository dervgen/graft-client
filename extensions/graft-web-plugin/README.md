# graft-web-plugin

Zero-build **Manifest V3** Chrome Side Panel & **Antigravity 3-Pane Workbench** extension (`v0.3.0`, `minimum_chrome_version: 114`) for `graft` MCP confirmation dialogs in **Gemini Web Chat Mode** (`https://gemini.google.com/*`), with 4-tier permission modes, full **74 active static tools** (`54` agent + `7` control-plane + `13` remote config) plus dynamic `ext_*` plugin governance, draft `/app` and Gem `/gem/*` routing, controlled background tab keepalive, tab group & Memory Saver protection, optional Port-scoped Console Bridge (`gplg1_*`), direct E2E-encrypted P2P WebRTC agent task/file inspection (`graft-tasks-v1`), Markdown/code Split Reader, and a bilingual (`zh-CN` / `en`) approval timeline with diagnostics.

> Note: Architecture details live in [`docs/web-plugin-architecture.md`](../../docs/web-plugin-architecture.md). Server-side specs (`RFC-0036` / `RFC-0010`) and deployment guides live in the private `graft-server` repository.

## Security Guarantees

- **Zero RPC Interception**: Never patches `window.fetch` or `XMLHttpRequest.prototype`, and never accesses cookies, CDP, GraphQL, or `BardChatUi` / WebChannel. Content scripts, shared modules, and `sidepanel/panel.js` are 100% network-free.
- **Offline by Default & Minimal Permissions**: Declares only `permissions: ["storage", "sidePanel", "alarms", "tabGroups"]` and `host_permissions: ["https://gemini.google.com/*"]`. When unpaired, `service-worker.js` makes zero external network calls. `optional_host_permissions: ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"]` are requested per single origin only if you explicitly pair a `graft-console` URL in the **Console** tab (SSE stays active only while the Side Panel is open and aborts immediately when closed). Zero telemetry and zero `eval()` / `new Function()` / `.innerHTML` / inline scripts / inline styles at runtime.
- **Strict Dialog & Inline Card Scoping**: Requires explicit `appNames` match (default `["graft"]`), strips invisible/bidi Unicode characters, traverses open Shadow DOM and `<slot>` with inline-no-space / block-space concatenation, walks past Angular `.card-actions` button rows without merging sibling cards, preserves short single-line inline `<code>` badges while blocking `<pre>`/`textarea`/`input`/`contenteditable`/`font-size: 0` spoofing, guards mixed multi-tool unknown tokens fail-closed, debounces Angular button repaints (`1500 ms`), and re-syncs SPA `pushState` route & DOM evaluation before delayed clicks (`policyEpoch`).
- **Server Gates Intact**: Client-side auto-confirmation only reduces repetitive clicking in Chat Mode and never bypasses server-side 6-layer `mcpscope`, `bwrap` sandboxing, `os.OpenRoot`, `E_BASELINE_IMMUTABLE`, `E_PROTECTED_BRANCH`, `confirm=true` (`github_merge_pr` / `package_publish` / high-cost Colab GPUs), or `head_sha` optimistic locking.

## 4-Tier Modes <-> `graft` 54 tools (+ 20 Control/Config & Dynamic `ext_*`) Mapping

| Mode | Tier A (39: 33 agent + 6 control/config) | Tier B (32: 18 agent + 14 control/config) | Tier C (3: `package_publish`, `github_merge_pr`, `colab_apply`) | Background Keepalive & Tab Group |
|---|---|---|---|---|
| **Review** | Manual confirm | Manual confirm | Manual confirm | **Unconditionally off** (ignores tier and per-tool overrides) |
| **Ask** | Auto, **Allow once only** | Manual confirm | Manual confirm | Keepalive per toggle; no forced grouping |
| **Auto (default)** | Auto, prefer "Always allow" | Manual confirm | Manual confirm | Keepalive per toggle; no forced grouping |
| **Turbo** | Auto, prefer "Always allow" | Auto (toggleable) | **Auto (toggleable)** | Auto-join tab group + Memory Saver protection + keepalive |

### 54 tools Core Agent Breakdown + 20 Control/Config Tools (Synced with `protocol/tools.json` & `mcpscope/mapping.go`)

- **Agent Tier A (33)**: `list_workspaces`, `fork_workspace`, `create_workdir`, `workspace_context`, `list_files`, `read_file`, `search_text`, `inspect_file`, `git_inspect`, `edit_file`, `workspace_notes`, `run_tests`, `run_check`, `format_code`, `build_project`, `run_recipe`, `task_status`, `task_cancel`, `github_list_repos`, `github_clone`, `github_pr_status`, `github_issue`, `github_rebase`, `github_actions`, `github_search`, `init_workspace_env`, `dev_env`, `ssh_list_targets`, `colab_list`, `fleet_manage`, `fleet_inspect`, `review_ledger`, `list_actions`
- **Agent Tier B (18)**: `add_worktree`, `remove_worktree`, `delete_workdir`, `prune_workdirs`, `sandbox_manage`, `git_manage`, `manage_deps`, `run_custom`, `run_action`, `github_submit_pr`, `github_pr_comment`, `github_issue_manage`, `github_pr_manage`, `github_pr_review`, `github_release`, `ssh_run_task`, `colab_run_task`, `colab_release`
- **Agent Tier C (3)**: `package_publish`, `github_merge_pr`, `colab_apply`
- **Control-Plane (`connector`, 7)**: Tier A (`list_agents`, `select_agent`, `list_sessions`, `get_agent_diagnostics`), Tier B (`close_session`, `agent_mode`, `plugin_manage`)
- **Remote Config (`config`, 13)**: Tier A (`agent_config_get`, `agent_config_plan`), Tier B (11 write/dual-mode `agent_*` tools)
- **Dynamic `ext_*` & Legacy Guards (3)**: `ext_*` tools resolve from paired Console `syncedPluginTools` or offline safe heuristics (destructive/exec -> C, trusted built-in read-only -> A, default -> B); legacy `run_command`/`ssh_exec`/`colab_exec` remain guarded.

## Side Panel Tabs (5 Tabs)

1. **Tasks**: Inspect script mount status for standard chats, draft `/app` tabs (with per-tab draft mode presets that promote automatically once a conversation ID is assigned), and Gem `/gem/<id>[/<cid>]` chats; switch per-conversation mode (`Review / Ask / Auto / Turbo`), toggle "Watch in tab group", and manage up to 100 tracked conversations.
2. **Policy**: Switch global default 4-tier mode, configure click strategy, Dry-Run, unknown-tool / app-wide always-allow toggles, dynamic `ext_*` & unsandboxed escalation policy, click delay, app names, plus scope-filtered (`All / Agent / Control / Config`) Tier A/B/C switches and 74 per-tool overrides.
3. **Console (Opt-In)**: Offline by default; optionally pair with `graft-console` via Device Code (`gplg1_*`) to sync online agent `sandbox_tier` & dynamic `ext_*` tiers, view active calls with emergency **Kill**, and approve/deny pending out-of-band `apr_*` tickets inline.
4. **History**: View counters, filter up to 200 records by conversation, action, and tier, plus "Rescan Now", "Copy Diagnostics", and "Clear Log".
5. **Settings**: Switch UI language (`auto` / `zh-CN` / `en`), configure background tab keepalive, auto-grouping, Memory Saver discard protection, sanitized policy JSON export/import, and reset defaults.

## Antigravity 3-Pane Workbench (`workbench/workbench.html`, `v0.3.0`)

Click **Workbench** in the Side Panel top header to open an independent extension tab (`chrome-extension://<id>/workbench/workbench.html`) modeled after an Antigravity workspace:

- **Left Pane**: Open `gemini.google.com` conversation tabs (click to mirror or focus) and paired online `graft-agent` nodes.
- **Center Pane**: Read-only Gemini conversation stream rendered via zero-`innerHTML` `shared/safe-markdown.js`, a collapsible **Markdown & Source Split Reader** (`Rendered / Source / Split`) for reading generated `.md` specs and code blocks side-by-side, and a user-initiated prompt draft/send composer. Degrades gracefully with a non-fatal banner if Gemini Web changes its page layout (`shared/gemini-dom-adapter.js`).
- **Right Pane**: Extracted conversation/agent `.md` & file index plus **Live Agent Inspector (P2P WebRTC)** over `graft-tasks-v1` (via `/api/v1/plugin/rtc/*` blind signaling — zero task records or file contents ever stored on `graft-console`). When an agent disables remote viewing (`403 remote_view_disabled` or mid-stream `graft-agent rtc reject`), Workbench displays a non-blocking top-right Floating Toast (`aria-live="polite"`) and latches `rejectedLatch` (zero auto-reconnect loops) while keeping the left and center chat panes fully usable.

## Installation & Migration

> **Post-M4 Note**: `graft-console` no longer serves the legacy `web-antigravity.zip` bundle; load the unpacked extension directory directly from this repository.

### Option A: Load Unpacked from Source (Recommended)
1. Clone or download [`dervgen/graft-client`](https://github.com/dervgen/graft-client).
2. Open `chrome://extensions` in Chrome -> enable **Developer mode** -> click **Load unpacked** -> select `extensions/graft-web-plugin`.

> **Important**: Reload any Gemini tabs that were already open before installing or reloading the extension so `page-bridge.js` and `content.js` attach; the Side Panel shows a warning badge if a tab is unmounted.

## Troubleshooting & Diagnostics

- **Confirmation dialogs are not auto-handled**: Open Side Panel **Policy** -> enable **Dry-Run**, go to **History -> Rescan Now**, and click **Copy Diagnostics** for a redacted snapshot (candidate container tags, visible buttons, and skip reasons such as `unknown_tool` / `blocked_by_policy` / `always_allow_scope_too_broad` / `review_mode`).
- **Clicking toolbar icon does not open Side Panel**: Confirm Chrome 114+ and no conflicting extension popup; click reload on `chrome://extensions` if needed.
- **Background tabs slow down**: Verify the conversation is not in `Review` mode, global `Enabled` is on, and **Settings -> Background Tab Keepalive** is enabled; to prevent Memory Saver discarding, check "Add to Monitored Group" or switch to `Turbo`.
- **Badge states**: Gray `OFF` = globally paused; Amber `DRY` = Dry-Run mode; Teal number = cumulative auto-approvals (capped at `999+`).

## Development & Validation

```bash
# Run extension unit tests and MV3/CSP/i18n/CSS-class/zero-RPC validation (Node 22+, 69+ unit & regression tests)
node --test extensions/graft-web-plugin/test/*.test.mjs
node extensions/graft-web-plugin/test/validate.mjs

# Optional: run real Chrome MV3 end-to-end test (zero npm deps, auto-detects local Chrome or CHROME_PATH)
node extensions/graft-web-plugin/test/e2e-chrome.mjs
```

`validate.mjs` checks MV3 `manifest.json`, actual PNG IHDR icon dimensions, `openPanelOnActionClick: true` (catching `openPanelOnActionIconClick` typos), UTF-8 without BOM + `LF` line endings, CSP safety (zero inline scripts/styles), zero `fetch`/`XHR`/`BardChatUi` hooks, `_locales/{en,zh_CN}` and `shared/i18n.js` key parity, and zero-drift sync with `github.com/dervgen/graft-common/toolspec/catalog.go`, `protocol/tools.json`, `mcpscope/mapping.go` (77-tool bijection), and `protocol/contract.json`.
