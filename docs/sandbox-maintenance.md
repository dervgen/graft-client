# Sandbox Workspace Lifecycle, Auto-GC & Maintenance

`graft-agent` manages both single-repo session workspaces (`ws_*`, created by `fork_workspace`, `github_clone`) and RFC-0026 multi-repo workdirs (`wd_*`) through a unified `SandboxManager`.

## 1. Default Quotas & Hot-Reloadable Configuration

All 6 sandbox capacity and garbage-collection settings live under `resources` in `agent.json` and support **zero-restart hot reload** (via `graft-agent sandbox limits`, LocalAPI `PATCH /local/v1/sandbox/limits`, Electron Desktop UI, or MCP `sandbox_manage` / `agent_config_set_limits`):

| Field (`agent.json`) | Default | Range | Description |
|---|---:|---|---|
| `resources.max_workspaces` | `128` | `1..512` | Max active workspaces (baselines + session workspaces) |
| `resources.max_workdirs` | `128` | `1..512` | Max active RFC-0026 multi-repo workdirs |
| `resources.workspace_ttl_hours` | `24` | `1..720` | Absolute TTL for unpinned session workspaces |
| `resources.workspace_idle_ttl_hours` | `12` | `1..720` | Idle TTL for clean, unpinned session workspaces |
| `resources.auto_gc_interval_minutes` | `10` | `1..1440` | Background Auto-GC sweep interval |
| `resources.auto_cleanup_merged_pr` | `true` | `true/false` | Automatically clean up clean workspaces/worktrees after PR/branch merge |

Example `agent.json` snippet:

```json
{
  "resources": {
    "max_memory_mb": 4096,
    "tmpfs_mb": 10240,
    "max_disk_gb": 30,
    "command_timeout_seconds": 180,
    "max_workspaces": 128,
    "max_workdirs": 128,
    "workspace_ttl_hours": 24,
    "workspace_idle_ttl_hours": 12,
    "auto_gc_interval_minutes": 10,
    "auto_cleanup_merged_pr": true
  }
}
```

## 2. Automatic Cleanup & Safety Guardrails

### Triggers
1. **Scheduled Auto-GC** (every `auto_gc_interval_minutes`, default `10m`): runs the 6-tier sweep across expired trash files (`>7d`), orphaned directories (`>5m` grace), merged PRs/branches (local state + `git merge-base --is-ancestor` + rate-limited remote PR check), expired TTL items, idle clean workspaces, quota (`>=80%`) / soft-disk (`<10 GiB`) LRU eviction, and `WorkdirManager.Prune`.
2. **Post-Merge Immediate Cleanup**: when `github_merge_pr` merges a PR and `auto_cleanup_merged_pr` is enabled, `graft-agent` immediately cleans up the associated clean, unpinned workspace/worktree and reports `workspace_cleaned` / `cleaned_workspaces`.
3. **Preflight GC**: when workspace or workdir utilization reaches `>=80%` right before creating a new workspace/workdir, a lightweight Auto-GC sweep runs automatically to reclaim finished slots before returning a quota error.

### Non-Negotiable Safety Guardrails
- **Immutable baselines** (`immutable=true` / `kind="baseline"`) are never removed by Auto-GC or batch cleanup.
- **Pinned workspaces/workdirs** are exempt from TTL expiration, idle eviction, post-merge cleanup, and LRU eviction.
- **Running tasks** are never evicted (even with `force=true`).
- **`ro_deps` referenced workspaces** are protected while another active workspace depends on them.
- **Dirty workspaces** (uncommitted changes or unpushed commits) are never silently dropped before TTL expiration unless `force=true` is passed; when reclaimed after TTL expiration, uncommitted diffs are first archived to `<data_dir>/sandbox/trash/<id>_<ts>.patch.gz`.

## 3. CLI Reference (`graft-agent sandbox`)

When the daemon is running, CLI commands automatically route through the live daemon's LocalAPI (sharing active-task locks and zero-restart hot reload). When the daemon is stopped, they fall back cleanly to offline mode against `agent.json` and `data_dir`.

```bash
# Show capacity, disk watermarks, Auto-GC schedule, and reclaimable counts
graft-agent sandbox status [--json]

# List managed workspaces and workdirs
graft-agent sandbox list [--kind all|session|baseline] [--state all|active|expired|merged|idle] [--repo owner/repo] [--status] [--json]

# Preview or run cleanup
graft-agent sandbox cleanup --scope auto --dry-run
graft-agent sandbox cleanup --scope merged --check-remote-pr
graft-agent sandbox cleanup --scope idle --older-than-hours 6

# Delete specific workspace(s) or workdir(s)
graft-agent sandbox delete ws_abc123 [--force] [--keep-branches] [--dry-run]

# Protect or extend lifetime of a workspace/workdir
graft-agent sandbox pin ws_abc123
graft-agent sandbox unpin ws_abc123
graft-agent sandbox extend-ttl ws_abc123 --hours 48

# View or live-update quota and Auto-GC limits
graft-agent sandbox limits
graft-agent sandbox limits --max-workspaces 256 --max-workdirs 128 --gc-interval-minutes 15 --auto-cleanup-merged=true

# Inspect or purge archived .patch.gz trash files
graft-agent sandbox trash list
graft-agent sandbox trash purge [--dry-run]
```

## 4. LocalAPI Reference (`/local/v1/sandbox/*`)

Authenticated via Bearer token (loopback TCP) or OS-verified local IPC socket (Unix socket / Windows Named Pipe):

- `GET /local/v1/sandbox/status` — Unified capacity, disk watermarks, GC schedule, and storage capabilities
- `GET /local/v1/sandbox/workspaces` — Filtered/paginated list (`kind`, `repo`, `state`, `include_status`, `limit`, `offset`)
- `POST /local/v1/sandbox/cleanup` — Run scoped cleanup (`scope`, `workspace_ids`, `repo`, `older_than_hours`, `check_remote_pr`, `force`, `keep_branches`, `dry_run`)
- `DELETE /local/v1/sandbox/workspaces/{id}` — Delete a specific workspace or workdir (`?force=true&keep_branches=true&dry_run=true`)
- `POST /local/v1/sandbox/workspaces/{id}/pin` — Set `{"pinned": true|false}`
- `POST /local/v1/sandbox/workspaces/{id}/ttl` — Set `{"ttl_hours": N}` (`1..720`)
- `GET /local/v1/sandbox/limits` — Read current effective limits
- `PATCH /local/v1/sandbox/limits` — Validate, persist, and hot-reload quota & Auto-GC limits
- `GET /local/v1/sandbox/trash` — List archived `.patch.gz` patches
- `POST /local/v1/sandbox/trash/purge` — Purge archived patches (`{"dry_run": true|false}`)

## 5. MCP & Desktop UI Integration

- **Remote-Aligned Default Base Resolution (RFC-0041)**: `create_workdir`, `add_worktree`, and `fork_workspace` are strictly offline by default (`fetch=false`) and resolve their starting commit from the local remote-aligned default branch (`refs/remotes/origin/HEAD` → `origin/main` → `origin/master` → non-temporary `origin/<hintBranch>`, falling back to local `main`/`master`/`HEAD` only when no `origin` refs exist). Temporary local checkout branches on a baseline are never silently inherited unless explicitly requested via `ref="HEAD"` or a specific commit `sha`. Responses report `base_ref`, `base_ref_source`, and (when the source checkout `HEAD` was bypassed) `base_ref_note`.
- **MCP (`sandbox_manage`)**: exposes 12 actions — `status`, `list`, `get_limits`, `list_trash` (read-only) and `cleanup`, `delete`, `pin`, `unpin`, `extend_ttl`, `gc_now`, `set_limits`, `purge_trash` (write). Host absolute paths are never exposed in MCP responses.
- **Desktop UI (`desktop/`)**:
  - **Resources & Logging → Workspace Quotas & Auto-GC**: edit and validate all 6 quota & Auto-GC fields.
  - **Sandbox Workdirs**: view unified workspace/workdir capacity, trigger scoped cleanup with optional remote PR merge verification, purge archived patch trash, and filter/pin/extend-TTL/delete individual session workspaces.

## 6. Linux `bwrap` Build Cache Persistence & `just` Recipe Discovery

### Persistent vs. Read-Only Cache Mounts
Inside Linux `bwrap` offline sandboxes (`--unshare-net`), `graft-agent` separates mutable compilation caches from immutable dependency stores under `/var/lib/graft/cache`:

| Cache | Host Directory (`<data_dir>/cache/...`) | Sandbox Mount & Env Var | Mount Mode | Tier & Safety Guard |
|---|---|---|---|---|
| **Go build cache** | `gocache` | `/var/lib/graft/cache/go/gocache` (`GOCACHE`) | Read-write (`--bind`) | Tier 1 GC; `os.Lstat` rejects symlinks/missing dirs (falls back to `/tmp/gocache`) |
| **`golangci-lint` cache** | `golangci-lint` | `/var/lib/graft/cache/go/golangci-lint` (`GOLANGCI_LINT_CACHE`) | Read-write (`--bind`) | Tier 1 GC; `os.Lstat` rejects symlinks/missing dirs (falls back to `/tmp/golangci-lint`) |
| **Bazel disk cache** | `bazel/disk_cache` | `/var/lib/graft/cache/bazel/disk_cache` (`BAZEL_DISK_CACHE`) | Read-write (`--bind`) | Tier 1 GC; `os.Lstat` rejects symlinks/missing dirs |
| **Go modules / Bazel archives / pnpm** | `gomod`, `bazel/{repo_cache,distdir,bazelisk}`, `npm/{pnpm-store,corepack}` | `/var/lib/graft/cache/...` | Read-only (`--ro-bind-try`) | Tier 2/3 GC; immutable inside sandbox |

### Auto-Generated `sandbox.bazelrc`
`devenv.EnsureLayout()` invokes `EnsureSandboxBazelRC()` to atomically create `<data_dir>/cache/bazel/sandbox.bazelrc` when absent (never overwriting operator-customized files or symlinks). When present as a regular file, `bwrap` mounts it read-only at `/etc/bazel.bazelrc` with:
- Offline repository/archive paths (`--repository_cache`, `--distdir`) and persistent `--disk_cache`
- `--modify_execution_info=CppLink=+no-remote-cache` (prevents large static ELF binaries from evicting `.o` compile artifacts)
- `--copt=-ffile-compilation-dir=.` and Bazel 9 in-memory `.d`/`jdeps` + compile resource estimation flags

### Parameterized `just` Recipes & Bounded `import` / `import?`
Both `workspace_context` and `run_recipe(runner="just")` recognize parameterized recipes (including default values such as `bz-profile target="//..." mode="build":`, variadic `*args`/`+files`, and `@`-prefixed quiet recipes) while excluding top-level `:=` variable assignments. Relative `import` / `import?` directives are traversed with cycle detection and a max depth of 4, strictly confined to the workspace root and explicitly mounted `ro_deps` (e.g. `../shared-env/just/bazel.just`); unmounted sibling paths and `..` escapes are rejected fail-closed. Passing `args` to `run_recipe` supplies positional arguments only (leading `-` flags and `key=value` overrides remain blocked).
