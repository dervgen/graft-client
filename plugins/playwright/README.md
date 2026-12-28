# `@graft-client/plugin-playwright` (Optional)

Standalone optional MCP stdio plugin for `graft-agent`, keeping the core Go `graft-agent` binary zero-CGO and free of Chromium/Node dependencies.

## Capabilities (13 Tools)

- `navigate` — allowlisted HTTP(S) origins only (`localhost` / `127.0.0.1` / `[::1]` by default; supports optional `viewport` / `device` presets)
- `resize` — in-place viewport switching (`desktop` `1440x900`, `tablet` `768x1024`, `mobile` `390x844`, or explicit `320..3840 × 320..2160`) without reloading DOM state
- `snapshot` — compact ARIA accessibility tree (preferred over screenshots to save tokens)
- `interact` — `click` / `double_click` / `right_click` / `hover` / `fill` / `clear` / `select` / `press` with optional `button`, `modifiers`, and `credential_ref` env var injection
- `pointer` — coordinate or element-relative (`{selector, rx, ry}`) mouse gestures (`move`, `down`, `up`, `click`, `double_click`, `drag`, `wheel`) with `button`, `modifiers`, and bounded `steps`/`delay_ms` for 3D canvas/gizmo/slider debugging
- `keyboard` — page-level `press` / `down` / `up` / `type` / `ime_compose` (dispatches `compositionstart`/`compositionupdate`/`compositionend` to verify IME guards)
- `inspect_element` — read-only DOM/layout/hit-test probe (`elementsFromPoint` stack, `pointer-events`, `z-index`, `activeElement`, and `<canvas>` backing size vs CSS DPR mismatch detection)
- `screenshot` — isolated page, selector, or `clip` capture (with optional in-place `viewport` / `device` resize) capped at `max_image_bytes` (default `1.5 MiB`, hard ceiling `2 MiB`)
- `console` — redacted console errors, warnings, WebGPU/WebGL diagnostics, and `pageerror` entries
- `network` — read-only ring buffer of failed/slow HTTP requests and WebSocket lifecycle events (never exposes auth headers, cookies, or bodies)
- `perf_metrics` — read-only rAF FPS / P95 frame time, DOM count, JS heap, and optional canvas blank/luma statistics
- `trace_session` — bounded Playwright trace recording (`start`/`stop`/`status`, screenshots + DOM snapshots, zero sources) with FIFO rotation and 32 MiB cap
- `close` — tears down isolated browser context (or disconnects cleanly in loopback CDP attach mode without closing the host app)

## Local Host Runtime Config (`agent.json` under `plugins.playwright.config`)

These options are configured strictly in local `agent.json` and cannot be overridden remotely:
- `headless` (boolean, default `true`): set `false` on desktop Windows/macOS to watch real-GPU rendering live
- `enable_webgpu` (boolean, default `false`): adds `--enable-unsafe-webgpu` and `--ignore-gpu-blocklist`
- `software_gpu` (boolean, default `false`): adds ANGLE SwiftShader flags for headless CI nodes
- `device_scale_factor` (number `0.5..3.0`): simulate HiDPI scaling (e.g. `1.5` for Windows 150%)
- `cdp_endpoint` (string): loopback-only `http://127.0.0.1:<port>` / `http://localhost:<port>` to attach to a running Electron or Chrome instance
- `allow_cdp_file_urls` (boolean, default `false`): opt-in for packaged Electron `file://` dist pages under CDP attach
- `trace_max_files` (integer `1..50`, default `10`): FIFO retention cap for saved trace archives

## Security Boundaries

1. **Permanent blocklist**: `gemini.google.com`, `bard.google.com`, `oauth-redirect*.googleusercontent.com`, `169.254.169.254`, and `metadata.google.internal` are blocked even if added to `allowed_origins` or open in a CDP-attached browser.
2. **Loopback-only CDP**: `cdp_endpoint` rejects non-loopback hosts, non-HTTP schemes, credentials, and paths in both Go config validation and JS runtime policy.
3. **Zero arbitrary eval**: all DOM/perf/IME probes use fixed read-only code paths; use `chrome-devtools` MCP if arbitrary JS console evaluation is explicitly desired.
4. **Zero private test fixtures**: Apache-2.0 clean; unit tests live in `plugins/playwright/test/*.test.mjs`, while private red-team payloads live strictly in `graft-test`.

## Setup

```bash
cd plugins/playwright
npm install playwright
npx playwright install chromium
npm test
```
