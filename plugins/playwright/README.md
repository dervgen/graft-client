# `@graft-client/plugin-playwright` (Optional)

Standalone optional MCP stdio plugin for `graft-agent`, keeping the core Go `graft-agent` binary zero-CGO and free of Chromium/Node dependencies.

## Capabilities

- `navigate` — allowlisted HTTP(S) origins only (`localhost` / `127.0.0.1` / `[::1]` by default; supports optional `viewport` / `device` presets)
- `resize` — in-place viewport switching (`desktop` `1440x900`, `tablet` `768x1024`, `mobile` `390x844`, or explicit `320..3840 × 320..2160`) without reloading DOM state
- `snapshot` — compact ARIA accessibility tree (preferred over screenshots to save tokens)
- `interact` — `click` / `fill` / `select` / `press` (supports `credential_ref` env var injection so passwords stay out of LLM prompts)
- `screenshot` — isolated page or selector capture (with optional in-place `viewport` / `device` resize) capped at `max_image_bytes` (default `1.5 MiB`, hard ceiling `2 MiB`)
- `console` — redacted console errors
- `close` — tears down browser context and ephemeral profile

> Note: Interactive headful login (`auth_open`) is intentionally not exposed in the stdio MCP catalog until interactive desktop confirmation is wired; use `interact` with `credential_ref` against local test origins instead.

## Security Boundaries

1. **Permanent blocklist**: `gemini.google.com`, `bard.google.com`, `oauth-redirect*.googleusercontent.com`, `169.254.169.254`, and `metadata.google.internal` are blocked even if added to `allowed_origins`.
2. **Ephemeral profile**: never attaches to your daily Chrome profile.
3. **Zero private test fixtures**: Apache-2.0 clean; unit tests live in `plugins/playwright/test/*.test.mjs`, while private red-team payloads live strictly in the private `graft-test` repository.

## Setup

```bash
cd plugins/playwright
npm install playwright
npx playwright install chromium
npm test
```
