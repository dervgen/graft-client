# `graft-web-plugin` Architecture & Engineering Guide (v0.2.0)

`extensions/graft-web-plugin/` is a zero-build **Manifest V3** Chrome Side Panel companion extension (`minimum_chrome_version: 114`) tailored for **Gemini Web Chat Mode** (`https://gemini.google.com/*`).

> **Task Mode vs. Chat Mode**: Gemini Web **Task Mode** natively runs multi-step remote MCP calls without requiring any browser extension. In **Chat Mode** (interactive multi-turn chat, Gem conversations, multi-tab monitoring, and ad-hoc `@graft` invocations), Gemini Web still prompts per tool call. `graft-web-plugin` eliminates repetitive clicking in Chat Mode while preserving all server and agent security boundaries.

## 1. Non-Negotiable Security & Privacy Invariants

1. **Zero RPC Interception & Zero Content-Script Networking**:
   - `content/page-bridge.js`, `content/content.js`, `shared/*.js`, and `sidepanel/panel.js` never hook or invoke `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, cookies, CDP, GraphQL, or `BardChatUi`/WebChannel.
2. **100% Offline by Default (Opt-In Single-Origin Console Bridge)**:
   - When unpaired, `background/service-worker.js` performs zero external network requests.
   - `sidepanel/panel.html` enforces strict CSP (`default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'`).
   - Only when the user explicitly pairs a `graft-console` URL in the **Console** tab does the extension request `chrome.permissions.request({ origins: [origin + "/*"] })` and open a Port-scoped SSE stream (`/api/v1/plugin/stream`) strictly while the Side Panel is open. Disconnecting clears local tokens and revokes optional host permissions.
3. **Server & Agent Gates Stay Intact**:
   - Auto-approval only clicks Gemini Web's confirmation UI; it never bypasses control-plane 6-layer `mcpscope` + mode intersections, `orgpolicy`, `apr_*`/`mgrt_*` tickets, or local `graft-agent` `linux_bwrap`, `os.OpenRoot`, `E_BASELINE_IMMUTABLE`, `E_PROTECTED_BRANCH`, or `confirm=true` requirements.

## 2. Full MCP Tool Governance (74 Active Static + Dynamic `ext_*` + 3 Legacy Guards)

`shared/tools.js` mirrors all **77 static tool keys** from `github.com/dervgen/graft-common/mcpscope/mapping.go` (enforced 1:1 by `test/validate.mjs`):

| Scope | Count | Tier A (39) | Tier B (32) | Tier C (3) |
|---|---:|---:|---:|---:|
| **Agent (`agent`)** | 54 | 33 | 18 | 3 (`package_publish`, `github_merge_pr`, `colab_apply`) |
| **Control Plane (`connector`)** | 7 | 4 (`list_agents`, `select_agent`, `list_sessions`, `get_agent_diagnostics`) | 3 (`close_session`, `agent_mode`, `plugin_manage`) | 0 |
| **Remote Config (`config`)** | 13 | 2 (`agent_config_get`, `agent_config_plan`) | 11 (`agent_*` write/dual-mode tools with read/write `altTitles`) | 0 |
| **Legacy Guard (`legacy`)** | 3 | 0 | 3 (`run_command`, `ssh_exec`, `colab_exec`; fail-closed escalated to C on `unsandboxed_trusted`) | 0 |

### Dynamic `ext_<plugin>_<tool>` Resolution & Fail-Closed Multi-Tool Arbitration

1. **Resolution order**: `settings.toolOverrides[name]` -> paired Console `syncedPluginTools[name].riskTier` (max tier across online agents) -> offline safe heuristic (destructive/exec verbs -> Tier **C**; trusted built-in read-only suffixes -> Tier **A** when `extReadOnlyAsTierA=true`; default -> `settings.extDefaultTier`, default **B**).
2. **Mixed-prompt fail-closed guard**: `findUnknownToolTokens` scans imperative tool-call clauses so a prompt mixing a known Tier A tool (`read_file`) with an unregistered tool token cannot bypass `allowUnknownTools: false`.
3. **Sandbox escalation**: When paired with a single online `unsandboxed_trusted` agent and `escalateUnsandboxedExec=true`, local execution tools (`run_tests`, `build_project`, `run_recipe`, `manage_deps`, `run_custom`, `run_command`, etc.) escalate to Tier **C**.

## 3. Chat Mode DOM Scanning, Routing & Anti-Bounce Pipeline

1. **Two-Phase Context-Aware Inline Card Discovery (`content/content.js`)**:
   - Walks up to `MAX_CARD_ANCESTOR_STEPS = 12` composed ancestors (`composedParent`), skipping pure button rows (`.card-actions`) whose prose length after stripping button labels is insufficient, and stops before swallowing sibling confirmation cards (when negative button count increases).
   - Supports `[role="dialog"]`, `[role="alertdialog"]`, `mat-dialog-container`, `mat-bottom-sheet-container`, and `dialog[open]`.
2. **Short Inline `<code>` Preservation**:
   - Allows single-line inline `<code>` badges (`<= 64` chars outside `<pre>`) in `appText` so prompts such as `Allow <code>graft</code> to run ...` match cleanly, while `<pre>`, `<textarea>`, `<input>`, `[contenteditable]`, hidden subtrees, and `font-size: 0` remain strictly excluded.
3. **Draft `/app`, Gem `/gem/<id>[/<cid>]`, and Instant SPA Route Sync**:
   - `shared/modes.js` (`extractGeminiTabContext`) models `/app`, `/u/<n>/app`, `/gem/<gemId>`, and `/gem/<gemId>/<cid>`.
   - `content/page-bridge.js` wraps `history.pushState`/`replaceState` to dispatch `web-antigravity:routechange` (zero network hooks); `content.js` increments `policyEpoch` immediately to cancel cross-chat TOCTOU clicks, and `service-worker.js` promotes per-tab draft mode presets when `/app` receives a conversation ID.
4. **Repaint Cooldown Lock**:
   - `recentApprovals` tracks `${cid || "draft"}|${sortedTools}|${buttonKind}` for `1500 ms` (capped at 64 entries, cleared on `RESCAN_NOW` or `policyEpoch` change) to prevent double-clicking when Angular replaces DOM button instances mid-stream.

## 4. Verification Gates

```bash
just ext-check        # 69+ Node unit/contract/CSS-class tests + validate.mjs (77-tool SSOT bijection)
just ext-e2e          # Real headless Chrome MV3 CDP E2E (10 scenarios incl. Loopback Mock Console)
just check            # Full Go + SSOT + OSS hygiene gate
```
