# graft-web-plugin

Zero-build **Manifest V3** Chrome Side Panel extension (`minimum_chrome_version: 114`) for `graft` MCP confirmation dialogs on `https://gemini.google.com/*`, with 4-tier permission modes, per-conversation overrides and tracking, controlled background tab keepalive, tab group & Memory Saver protection, and a bilingual (`zh-CN` / `en`) approval timeline with diagnostics.

> Note: This extension lives in `graft-client/extensions/graft-web-plugin/`. Server-side design docs (RFC-0010), maintenance skills, and server deployment guides live in the private `graft-server` repository.

## Security Guarantees

- **Zero RPC Interception**: Never patches `window.fetch` or `XMLHttpRequest.prototype`, and never accesses cookies, CDP, GraphQL, or `BardChatUi` / WebChannel.
- **Minimal Permissions**: Declares only `permissions: ["storage", "sidePanel", "alarms", "tabGroups"]` and `host_permissions: ["https://gemini.google.com/*"]` (`tab.url` / `tab.title` are scoped strictly to Gemini origins without global `tabs` permission). `optional_host_permissions: ["https://*/*", "http://127.0.0.1/*", "http://localhost/*"]` are reserved for future opt-in console pairing (`background/console-client.js` is **not** wired into `service-worker.js` by default). Zero external network calls, zero telemetry, and zero `eval()` / `new Function()` / `.innerHTML` / inline scripts at runtime.
- **Strict Dialog Scoping**: Requires explicit `appNames` match (default `["graft"]`), strips invisible/bidi Unicode characters, traverses open Shadow DOM and `<slot>` with inline-no-space / block-space concatenation (preventing split `<span>` or hidden Shadow DOM bypasses), skips `pre`/`code`/`textarea`/`contenteditable` and hidden DOM, ignores pseudo-negative "Don't ask again" sibling buttons, blocks overly broad "Always allow" scopes, forces unknown tools down to allow-once, arbitrates multi-tool dialogs by highest risk tier, and re-syncs SPA route & DOM evaluation before delayed clicks (`policyEpoch` + fresh DOM evaluation).
- **Server Gates Intact**: Client-side auto-confirmation only reduces repetitive clicking and never bypasses server-side `bwrap` sandboxing, `os.OpenRoot`, `E_BASELINE_IMMUTABLE`, `E_PROTECTED_BRANCH`, `confirm=true` (`github_merge_pr` / high-cost Colab GPUs), or `head_sha` optimistic locking.

## 4-Tier Modes <-> `graft` 54 tools A/B/C Mapping

| Mode | Tier A (33) | Tier B (18) | Tier C (3: `package_publish`, `github_merge_pr`, `colab_apply`) | Background Keepalive & Tab Group |
|---|---|---|---|---|
| **Review** | Manual confirm | Manual confirm | Manual confirm | **Unconditionally off** (ignores tier and per-tool overrides) |
| **Ask** | Auto, **Allow once only** | Manual confirm | Manual confirm | Keepalive per toggle; no forced grouping |
| **Auto (default)** | Auto, prefer "Always allow" | Manual confirm | Manual confirm | Keepalive per toggle; no forced grouping |
| **Turbo** | Auto, prefer "Always allow" | Auto (toggleable) | **Auto (toggleable)** | Auto-join tab group + Memory Saver protection + keepalive |

### 54 tools Breakdown (Mirrored from `protocol/tools.json` & `shared/tools.js`)

- **Tier A (33)**: `list_workspaces`, `fork_workspace`, `create_workdir`, `workspace_context`, `list_files`, `read_file`, `search_text`, `inspect_file`, `git_inspect`, `edit_file`, `workspace_notes`, `run_tests`, `run_check`, `format_code`, `build_project`, `run_recipe`, `task_status`, `task_cancel`, `github_list_repos`, `github_clone`, `github_pr_status`, `github_issue`, `github_rebase`, `github_actions`, `github_search`, `init_workspace_env`, `dev_env`, `ssh_list_targets`, `colab_list`, `fleet_manage`, `fleet_inspect`, `review_ledger`, `list_actions`
- **Tier B (18)**: `add_worktree`, `remove_worktree`, `delete_workdir`, `prune_workdirs`, `sandbox_manage`, `git_manage`, `manage_deps`, `run_custom`, `run_action`, `github_submit_pr`, `github_pr_comment`, `github_issue_manage`, `github_pr_manage`, `github_pr_review`, `github_release`, `ssh_run_task`, `colab_run_task`, `colab_release`
- **Tier C (3)**: `package_publish`, `github_merge_pr`, `colab_apply`

## Side Panel Tabs

1. **Tasks**: Inspect script mount status for the active Gemini conversation, switch per-conversation mode (`Review / Ask / Auto / Turbo`), toggle "Add to Monitored Group", one-click group tabs, manage up to 100 tracked/pinned conversations (focus, remove, ungroup), or add manually by URL / conversation ID (supports `/u/<n>/app/<cid>` multi-account paths).
2. **Policy**: Switch global default 4-tier mode, configure button click strategy (prefer "Always allow" vs. "Allow once" only), force allow-once for Tier B/C, Dry-Run simulation mode, unknown-tool toggle, click delay (`0..2000 ms`, default `200 ms`), app names (default `graft`), plus filterable Tier A/B/C switches and 54 per-tool overrides.
3. **History**: View allowed / always-allowed / allow-once / skipped / Dry-Run counters, filter up to 200 records by conversation, action, and tier, plus "Rescan Now", "Copy Diagnostics", and "Clear Log".
4. **Settings**: Switch UI language (Browser / Simplified Chinese / English), background tab anti-throttling keepalive (`page-bridge.js` controlled visibility / stalled `rAF` / `IntersectionObserver` / shared Web Lock + 30s `chrome.alarms` wake), auto-grouping & tab group title (default `Web Antigravity`, `cyan`), Memory Saver discard protection (`autoDiscardable: false`), and reset to defaults.

## Installation & Migration

> **Post-M4 Note**: `graft-console` no longer serves the legacy `web-antigravity.zip` bundle; load the unpacked extension directory directly from this repository.

### Option A: Load Unpacked from Source (Recommended)
1. Clone or download [`dervgen/graft-client`](https://github.com/dervgen/graft-client).
2. Open `chrome://extensions` in Chrome -> enable **Developer mode** -> click **Load unpacked** -> select `extensions/graft-web-plugin`.

### Upgrading from Legacy `dervgen-graft-auto-allow`
The legacy `extensions/dervgen-graft-auto-allow` Popup extension was replaced in PR #158 by `web-antigravity` (now `graft-web-plugin`). Remove or disable the old extension in `chrome://extensions` before loading `extensions/graft-web-plugin`, then reload all open Gemini tabs so two extensions do not contend on the same dialog.

> **Important**: Reload any Gemini tabs that were already open before installing or reloading the extension so `page-bridge.js` and `content.js` attach; the Side Panel shows a warning badge if a tab is unmounted.

## Troubleshooting & Diagnostics

- **Confirmation dialogs are not auto-handled**: Open Side Panel **Policy** -> enable **Dry-Run**, go to **History -> Rescan Now**, and click **Copy Diagnostics** for a redacted snapshot (candidate container tags, visible buttons, and skip reasons such as `unknown_tool` / `blocked_by_policy` / `always_allow_scope_too_broad` / `review_mode`).
- **Clicking toolbar icon does not open Side Panel**: Confirm Chrome 114+ and no conflicting extension popup; click reload on `chrome://extensions` if needed.
- **Background tabs slow down**: Verify the conversation is not in `Review` mode, global `Enabled` is on, and **Settings -> Background Tab Keepalive** is enabled; to prevent Memory Saver discarding, check "Add to Monitored Group" or switch to `Turbo`.
- **Badge states**: Gray `OFF` = globally paused; Amber `DRY` = Dry-Run mode; Teal number = cumulative auto-approvals (capped at `999+`).

## Development & Validation

```bash
# Run extension unit tests and MV3/CSP/i18n/zero-RPC validation (Node 22+, 62 unit & regression tests)
node --test extensions/graft-web-plugin/test/*.test.mjs
node extensions/graft-web-plugin/test/validate.mjs

# Optional: run real Chrome MV3 end-to-end test (zero npm deps, auto-detects local Chrome or CHROME_PATH)
node extensions/graft-web-plugin/test/e2e-chrome.mjs
```

`validate.mjs` checks MV3 `manifest.json`, actual PNG IHDR icon dimensions, `openPanelOnActionClick: true` (catching `openPanelOnActionIconClick` typos), UTF-8 without BOM + `LF` line endings, CSP safety, zero `fetch`/`XHR`/`BardChatUi` hooks, `_locales/{en,zh_CN}` and `shared/i18n.js` key parity, and zero-drift sync with `github.com/dervgen/graft-common/toolspec/catalog.go`, `protocol/tools.json`, and `protocol/contract.json`.
