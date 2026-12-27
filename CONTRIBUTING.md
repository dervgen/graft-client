# Contributing to `graft-client`

Thank you for contributing to `graft-client`! This Apache-2.0 repository contains the `graft-agent` local execution daemon, curated MCP plugin presets, Electron desktop UI, and local sandbox tooling.

## Core Design & Security Invariants

All contributions must preserve Graft's local-first security boundaries:

1. **Zero secrets in code or logs**: Never commit tokens, PATs, cookies, private keys, or internal hostnames/IPs. Secrets must stay encrypted in local host storage and never be logged or passed into sandboxed child environments.
2. **Workspace containment**: Every file read, write, or command execution must stay strictly inside `allowed_roots` / active workspace roots via `os.OpenRoot` / `O_NOFOLLOW` and fail closed on traversal or sensitive-path access.
3. **Zero-CGO Go core**: `graft-agent` builds with `CGO_ENABLED=0` across Linux, macOS, and Windows. Avoid CGO dependencies in core packages.
4. **English-only open-source repository**: All documentation, comments, commit messages, and PR descriptions in `graft-client` must be written in English.

## Pull Request Workflow

1. **Branch from `main`**: Never push directly to `main`. Use a focused feature branch (e.g. `feat/plugin-preset-linear`, `fix/sandbox-env-scrub`, `docs/contributing`).
2. **Conventional Commits**: Format commit messages and PR titles as `<type>(<scope>): <concise description>`.
3. **File hygiene**: Use UTF-8 (no BOM) with `LF` line endings.
4. **Tests required**: Include unit tests for happy paths and fail-closed security/error paths.

## Local Verification Gates

Run the repository checks before opening or updating a pull request:

```bash
just hygiene      # Open-source hygiene check (zero internal domains/secrets/leaked paths)
just ssot-check   # Verify protocol/tools.json and design-tokens parity with graft-common
just check        # Core Go gate: ssot-check, fmt-check, vet, lint, test-race, build-all, hygiene
just check-all    # Full repo gate: check + desktop-check, ext-check, playwright-test
```

## Submitting a Community MCP Plugin Preset

`graft-client` ships curated MCP plugin presets (all disabled by default until explicitly installed and enabled by the user). To propose a new preset:

1. **Preset specification**:
   - Declare transport (`stdio`, `streamable_http`, or built-in `plugin-serve`), required non-secret `allowed_env_keys`, and authentication mode (`none`, `secret_env`, `secret_header`, or local `oauth2`).
   - Never hardcode credentials or require uploading user tokens to the control plane.
   - Ensure the plugin responds cleanly to `graft-agent plugin doctor` health probes.
2. **Risk Tier classification (Tier A / B / C)**:
   - **Tier A (Read-Only)**: Pure inspection, search, or read-only metadata queries with zero side effects.
   - **Tier B (Scoped Write)**: Reversible edits, drafts, comments, or local workspace mutations that require user policy opt-in.
   - **Tier C (High-Impact / External Mutation)**: Destructive deletes, publishes, financial/billing actions, or privileged remote mutations — always gated behind explicit confirmation (`confirm=true` / out-of-band approval).
3. **Review checklist**:
   - [ ] Preset is off by default and documented with setup prerequisites and minimum required OAuth/API scopes.
   - [ ] Tool outputs are treated as untrusted data (`_meta.graft_untrusted_source`) to prevent indirect prompt injection.
   - [ ] Unit tests cover preset catalog serialization, secret-key redaction, and fail-closed validation.
   - [ ] `just hygiene` passes with zero warnings.

## Security Vulnerability Reporting & SLA

Please **do not** disclose suspected security vulnerabilities (such as sandbox escapes, symlink/path traversal, credential leaks, or OAuth/IPC bypasses) in public GitHub issues.

- **How to report**: Use GitHub Private Vulnerability Reporting on `dervgen/graft-client` (Security → Advisories → Report a vulnerability).
- **Response SLA**:
  - Initial acknowledgment within **48 hours**.
  - Triage and severity assessment within **5 business days**.
  - Coordinated fix and advisory release targeted within **14 days** for critical/high vulnerabilities and **30 days** for medium/low vulnerabilities.

## License

By contributing to `graft-client`, you agree that your contributions will be licensed under the [Apache License 2.0](LICENSE).
