import { useState } from "react";
import type React from "react";
import type {
  PruneWorkdirsResult,
  SandboxCleanupResult,
  SandboxStatusResult,
  SandboxWorkspaceItem,
  StorageCapabilitiesResponse,
  WorkdirSummary,
  WorktreeSummary,
} from "../env";
import { IconAlertCircle, IconCheck, IconFolder, IconRefresh, IconShield, IconTrash, IconWarning } from "../icons";
import { formatBytes, formatTS } from "../types";

export type PruneScope = "expired" | "merged" | "clean" | "all";
export type SandboxCleanupScope = "auto" | "expired" | "merged" | "idle" | "clean" | "orphans" | "all";

export interface WorkdirsTabProps {
  workdirs: WorkdirSummary[];
  storageCaps: StorageCapabilitiesResponse | null;
  sandboxStatus?: SandboxStatusResult | null;
  sandboxWorkspaces?: SandboxWorkspaceItem[];
  lastSandboxCleanup?: SandboxCleanupResult | null;
  loading: boolean;
  busyKey: string | null;
  pruning: boolean;
  error: string;
  lastPruneResult: PruneWorkdirsResult | null;
  onRefresh: () => void;
  onDeleteWorkdir: (id: string, opts: { force: boolean; keep_branches: boolean }) => Promise<void>;
  onDeleteWorktree: (
    workdirId: string,
    alias: string,
    opts: { force: boolean; keep_branch: boolean },
  ) => Promise<void>;
  onPrune: (scope: PruneScope, dryRun: boolean) => Promise<void>;
  onCleanupSandbox?: (opts: { scope: SandboxCleanupScope; check_remote_pr: boolean; dry_run: boolean }) => Promise<void>;
  onDeleteSandboxWorkspace?: (id: string, opts: { force: boolean; keep_branches: boolean }) => Promise<void>;
  onPinSandboxWorkspace?: (id: string, pinned: boolean) => Promise<void>;
  onExtendSandboxTTL?: (id: string, ttlHours: number) => Promise<void>;
  onPurgeSandboxTrash?: (dryRun: boolean) => Promise<void>;
}

function worktreeDirtyBadge(wt: WorktreeSummary): React.JSX.Element {
  const st = wt.status;
  if (!st) {
    return <span className="badge">status unknown</span>;
  }
  if (st.dirty || st.unpushed_commits > 0) {
    const parts: string[] = [];
    if (st.dirty) parts.push(`${st.dirty_files} dirty`);
    if (st.unpushed_commits > 0) parts.push(`${st.unpushed_commits} unpushed`);
    return (
      <span className="badge badge--warn">
        <IconWarning className="icon-sm" />
        {parts.join(", ")}
      </span>
    );
  }
  return (
    <span className="badge badge--ok">
      <IconCheck className="icon-sm" />
      clean
    </span>
  );
}

export function WorkdirsTab({
  workdirs,
  storageCaps,
  sandboxStatus,
  sandboxWorkspaces,
  lastSandboxCleanup,
  loading,
  busyKey,
  pruning,
  error,
  lastPruneResult,
  onRefresh,
  onDeleteWorkdir,
  onDeleteWorktree,
  onPrune,
  onCleanupSandbox,
  onDeleteSandboxWorkspace,
  onPinSandboxWorkspace,
  onExtendSandboxTTL,
  onPurgeSandboxTrash,
}: WorkdirsTabProps): React.JSX.Element {
  const [pruneScope, setPruneScope] = useState<PruneScope>("expired");
  const [sandboxScope, setSandboxScope] = useState<SandboxCleanupScope>("auto");
  const [checkRemotePR, setCheckRemotePR] = useState(false);
  const [wsKindFilter, setWsKindFilter] = useState<"all" | "session" | "baseline">("all");
  const [wsStateFilter, setWsStateFilter] = useState<"all" | "active" | "expired" | "merged" | "idle">("all");
  const [confirmDeleteWsId, setConfirmDeleteWsId] = useState<string | null>(null);
  const [forceDeleteWs, setForceDeleteWs] = useState(false);
  const [confirmDeleteWdId, setConfirmDeleteWdId] = useState<string | null>(null);
  const [forceDeleteWd, setForceDeleteWd] = useState(false);
  const [confirmDeleteWtKey, setConfirmDeleteWtKey] = useState<string | null>(null);
  const [forceDeleteWt, setForceDeleteWt] = useState(false);

  const totalDiskBytes = workdirs.reduce((acc, wd) => acc + (wd.disk_bytes || 0), 0);
  const caps = storageCaps?.capabilities;
  const managedWorkspaces = sandboxWorkspaces ?? [];
  const filteredWorkspaces = managedWorkspaces.filter((ws) => {
    if (wsKindFilter !== "all" && ws.kind !== wsKindFilter) return false;
    if (wsStateFilter === "expired" && !ws.expired) return false;
    if (wsStateFilter === "merged" && (ws.pr_state ?? "").toLowerCase() !== "merged") return false;
    if (wsStateFilter === "idle" && (ws.idle_hours ?? 0) < (sandboxStatus?.limits.workspace_idle_ttl_hours ?? 12)) {
      return false;
    }
    if (wsStateFilter === "active" && ws.expired) return false;
    return true;
  });

  return (
    <section className="view-enter skeleton-stack" aria-label="Sandbox workdirs">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>Sandbox Workdirs</h1>
          <p className="page-desc">
            Inspect active RFC-0026 multi-repo workdirs, writable worktrees, storage backends, and reclaim disk space.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" disabled={loading || pruning} onClick={onRefresh}>
            <IconRefresh className="icon-sm" />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </header>

      {error ? (
        <div className="banner banner--error" role="alert">
          <div className="banner-body">
            <IconAlertCircle className="icon-sm" />
            <span>{error}</span>
          </div>
        </div>
      ) : null}

      {sandboxStatus ? (
        <section className="card" aria-labelledby="sandbox-capacity-heading">
          <div className="card-header">
            <div className="card-header-copy">
              <h2 id="sandbox-capacity-heading">Sandbox Capacity &amp; Auto-GC</h2>
              <p className="muted">
                Unified workspace &amp; workdir quotas, scheduled garbage collection, and archived patch trash.
              </p>
            </div>
            <span
              className={`badge ${sandboxStatus.workspace_utilization_pct >= 80 ? "badge--warn" : "badge--ok"} tabular`}
            >
              {sandboxStatus.workspaces_active} / {sandboxStatus.limits.max_workspaces} workspaces (
              {sandboxStatus.workspace_utilization_pct.toFixed(0)}%)
            </span>
          </div>
          <div className="card-body">
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">Managed Workspaces</span>
                <span className="kv-value mono tabular">
                  {sandboxStatus.workspaces_active} / {sandboxStatus.limits.max_workspaces} ({sandboxStatus.workspaces_sessions} sessions ·{" "}
                  {sandboxStatus.workspaces_baselines} baselines)
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Multi-Repo Workdirs</span>
                <span className="kv-value mono tabular">
                  {sandboxStatus.workdirs_active} / {sandboxStatus.limits.max_workdirs} (
                  {sandboxStatus.workdir_utilization_pct.toFixed(0)}%)
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Reclaimable Items</span>
                <span className="kv-value mono tabular">
                  {sandboxStatus.workspaces_expired} expired · {sandboxStatus.workspaces_merged} merged ·{" "}
                  {sandboxStatus.orphaned_dir_count} orphans
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Auto-GC Policy</span>
                <span className="kv-value mono tabular">
                  every {sandboxStatus.limits.auto_gc_interval_minutes}m · TTL {sandboxStatus.limits.workspace_ttl_hours}h · idle{" "}
                  {sandboxStatus.limits.workspace_idle_ttl_hours}h · merged{" "}
                  {sandboxStatus.limits.auto_cleanup_merged_pr ? "auto" : "off"}
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Archived Patch Trash</span>
                <span className="kv-value mono tabular">
                  {sandboxStatus.trash_file_count} file(s) ({formatBytes(sandboxStatus.trash_bytes)})
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Last / Next Auto-GC</span>
                <span className="kv-value mono tabular">
                  {sandboxStatus.last_gc_at ? formatTS(sandboxStatus.last_gc_at) : "never"}
                  {sandboxStatus.next_gc_at ? ` → ${formatTS(sandboxStatus.next_gc_at)}` : ""}
                </span>
              </div>
            </div>
          </div>
          {onCleanupSandbox ? (
            <div className="card-footer">
              <div className="row">
                <label htmlFor="sandbox-cleanup-scope" className="visually-hidden">
                  Sandbox cleanup scope
                </label>
                <select
                  id="sandbox-cleanup-scope"
                  className="filter-select"
                  value={sandboxScope}
                  disabled={pruning}
                  onChange={(e) => setSandboxScope(e.target.value as SandboxCleanupScope)}
                >
                  <option value="auto">Auto (tiered GC)</option>
                  <option value="expired">Expired</option>
                  <option value="merged">Merged PRs</option>
                  <option value="idle">Idle clean</option>
                  <option value="clean">All clean</option>
                  <option value="orphans">Orphaned dirs</option>
                  <option value="all">All eligible</option>
                </select>
                <label className="check-control" htmlFor="sandbox-check-remote-pr">
                  <input
                    id="sandbox-check-remote-pr"
                    type="checkbox"
                    checked={checkRemotePR}
                    disabled={pruning}
                    onChange={(e) => setCheckRemotePR(e.target.checked)}
                  />
                  <span>Check remote PR</span>
                </label>
              </div>
              <div className="row">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={pruning}
                  onClick={() =>
                    void onCleanupSandbox({ scope: sandboxScope, check_remote_pr: checkRemotePR, dry_run: true })
                  }
                >
                  Preview Cleanup
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={pruning}
                  onClick={() =>
                    void onCleanupSandbox({ scope: sandboxScope, check_remote_pr: checkRemotePR, dry_run: false })
                  }
                >
                  <IconTrash className="icon-sm" />
                  Clean Sandbox
                </button>
                {onPurgeSandboxTrash ? (
                  <button
                    type="button"
                    className="btn btn-sm btn-danger-ghost"
                    disabled={pruning || sandboxStatus.trash_file_count === 0}
                    onClick={() => void onPurgeSandboxTrash(false)}
                  >
                    Purge Trash ({sandboxStatus.trash_file_count})
                  </button>
                ) : null}
              </div>
            </div>
          ) : null}
          {lastSandboxCleanup ? (
            <div className="card-body">
              <div className={`banner ${lastSandboxCleanup.dry_run ? "banner--info" : "banner--success"}`} role="status">
                <div className="banner-body">
                  <IconCheck className="icon-sm" />
                  <span>
                    {lastSandboxCleanup.dry_run ? "Sandbox cleanup preview: " : "Sandbox cleanup done: "}
                    {(lastSandboxCleanup.removed_workspaces ?? []).length} workspace(s),{" "}
                    {(lastSandboxCleanup.removed_workdirs ?? []).length} workdir(s),{" "}
                    {(lastSandboxCleanup.removed_orphans ?? []).length} orphan(s),{" "}
                    {formatBytes(lastSandboxCleanup.reclaimed_bytes)} reclaimed.
                  </span>
                </div>
              </div>
            </div>
          ) : null}
        </section>
      ) : null}

      <section className="card" aria-labelledby="storage-caps-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="storage-caps-heading">Storage Capabilities Probe</h2>
            <p className="muted">
              Filesystem capabilities detected for sandbox worktree materialization and disk watermarks.
            </p>
          </div>
          {caps ? <span className="badge badge--ok">default: {caps.default_backend}</span> : null}
        </div>
        <div className="card-body">
          {caps ? (
            <div className="kv-grid">
              <div className="kv-item">
                <span className="kv-label">Default Backend</span>
                <span className="kv-value">
                  <code className="inline-code">{caps.default_backend}</code>
                </span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Free Sandbox Disk</span>
                <span className="kv-value mono tabular">{formatBytes(storageCaps?.disk_free_bytes)}</span>
              </div>
              <div className="kv-item">
                <span className="kv-label">Zero-Copy Reflink</span>
                <div className="row">
                  <span className={`badge ${caps.reflink_supported ? "badge--ok" : "badge--warn"}`}>
                    {caps.reflink_supported ? "supported" : "unavailable"}
                  </span>
                  {caps.reflink_error ? <span className="muted">{caps.reflink_error}</span> : null}
                </div>
              </div>
              <div className="kv-item">
                <span className="kv-label">OverlayFS (bwrap_overlay)</span>
                <div className="row">
                  <span className={`badge ${caps.bwrap_overlay_supported ? "badge--ok" : "badge--warn"}`}>
                    {caps.bwrap_overlay_supported ? "supported" : "unavailable"}
                  </span>
                  {caps.bwrap_overlay_error ? <span className="muted">{caps.bwrap_overlay_error}</span> : null}
                </div>
              </div>
              <div className="kv-item">
                <span className="kv-label">Sandbox Root</span>
                <code className="path-code">{storageCaps?.sandbox_root || "—"}</code>
              </div>
              <div className="kv-item">
                <span className="kv-label">Active Workdirs Disk Usage</span>
                <span className="kv-value mono tabular">
                  {formatBytes(totalDiskBytes)} ({workdirs.length} active)
                </span>
              </div>
            </div>
          ) : (
            <p className="muted">Storage probe unavailable. Click Refresh to retry.</p>
          )}
        </div>
      </section>

      <section className="card" aria-labelledby="prune-workdirs-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="prune-workdirs-heading">Garbage Collection &amp; Prune</h2>
            <p className="muted">
              Preview or reclaim expired, merged, clean, or tiered-GC workdirs and idle HEAD snapshots.
            </p>
          </div>
          <div className="row">
            <label htmlFor="workdir-prune-scope" className="visually-hidden">
              Prune scope
            </label>
            <select
              id="workdir-prune-scope"
              className="filter-select"
              value={pruneScope}
              disabled={pruning}
              onChange={(e) => setPruneScope(e.target.value as PruneScope)}
            >
              <option value="expired">Expired only</option>
              <option value="merged">Merged PRs only</option>
              <option value="clean">Clean only (tiered GC)</option>
              <option value="all">All eligible (tiered GC)</option>
            </select>
            <button
              type="button"
              className="btn btn-sm"
              disabled={pruning}
              onClick={() => void onPrune(pruneScope, true)}
            >
              {pruning ? "Running..." : "Preview (Dry Run)"}
            </button>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={pruning}
              onClick={() => void onPrune(pruneScope, false)}
            >
              <IconTrash className="icon-sm" />
              Prune Now
            </button>
          </div>
        </div>
        {lastPruneResult ? (
          <div className="card-body">
            <div className={`banner ${lastPruneResult.dry_run ? "banner--info" : "banner--success"}`} role="status">
              <div className="banner-body">
                <IconCheck className="icon-sm" />
                <span>
                  {lastPruneResult.dry_run ? "Dry-run preview: " : "Prune completed: "}
                  {(lastPruneResult.removed_workdirs ?? []).length} workdir(s),{" "}
                  {(lastPruneResult.pruned_snapshots ?? []).length} snapshot(s),{" "}
                  {formatBytes(lastPruneResult.reclaimed_bytes)} reclaimed.
                </span>
              </div>
            </div>
          </div>
        ) : null}
      </section>

      {sandboxWorkspaces !== undefined ? (
        <section className="card" aria-labelledby="managed-workspaces-heading">
          <div className="card-header">
            <div className="card-header-copy">
              <h2 id="managed-workspaces-heading">
                Managed Workspaces ({filteredWorkspaces.length}
                {filteredWorkspaces.length !== managedWorkspaces.length ? ` / ${managedWorkspaces.length}` : ""})
              </h2>
              <p className="muted">
                Session workspaces and immutable repository baselines. Baselines and pinned sessions are protected from automatic GC.
              </p>
            </div>
            <div className="row">
              <label htmlFor="ws-kind-filter" className="visually-hidden">
                Workspace kind filter
              </label>
              <select
                id="ws-kind-filter"
                className="filter-select"
                value={wsKindFilter}
                onChange={(e) => setWsKindFilter(e.target.value as "all" | "session" | "baseline")}
              >
                <option value="all">All kinds</option>
                <option value="session">Sessions</option>
                <option value="baseline">Baselines</option>
              </select>
              <label htmlFor="ws-state-filter" className="visually-hidden">
                Workspace state filter
              </label>
              <select
                id="ws-state-filter"
                className="filter-select"
                value={wsStateFilter}
                onChange={(e) => setWsStateFilter(e.target.value as "all" | "active" | "expired" | "merged" | "idle")}
              >
                <option value="all">All states</option>
                <option value="active">Active</option>
                <option value="expired">Expired</option>
                <option value="merged">Merged PR</option>
                <option value="idle">Idle</option>
              </select>
            </div>
          </div>

          {filteredWorkspaces.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">
                <IconFolder className="icon-lg" />
              </span>
              <p className="empty-title">No matching workspaces</p>
              <p className="empty-desc">
                Session workspaces created via <code className="inline-code">github_clone</code> or{" "}
                <code className="inline-code">gitlab_clone</code> will appear here.
              </p>
            </div>
          ) : (
            <ul className="flat-list">
              {filteredWorkspaces.map((ws) => {
                const wsBusy =
                  busyKey === `ws:${ws.id}` || busyKey === `pin:${ws.id}` || busyKey === `ttl:${ws.id}`;
                const confirmingWs = confirmDeleteWsId === ws.id;
                const isBaseline = ws.kind === "baseline" || Boolean(ws.immutable);
                return (
                  <li className="op-row" key={ws.id}>
                    <div className="op-summary">
                      <div className="flat-row-main">
                        <div className="op-head">
                          <code className="inline-code">{ws.id}</code>
                          <span className="badge">{ws.kind}</span>
                          {ws.repo ? <strong>{ws.repo}</strong> : null}
                          {ws.branch ? <code className="inline-code">{ws.branch}</code> : null}
                          {ws.pinned ? (
                            <span className="badge badge--ok">
                              <IconShield className="icon-sm" />
                              pinned
                            </span>
                          ) : null}
                          {ws.expired ? <span className="badge badge--warn">expired</span> : null}
                          {ws.pr_number ? (
                            <span
                              className={`badge ${(ws.pr_state ?? "").toLowerCase() === "merged" ? "badge--ok" : ""}`}
                            >
                              PR #{ws.pr_number}
                              {ws.pr_state ? ` (${ws.pr_state})` : ""}
                            </span>
                          ) : null}
                          {ws.running ? <span className="badge badge--warn">running</span> : null}
                        </div>
                        <div className="op-meta">
                          <span>created {formatTS(ws.created_at)}</span>
                          {typeof ws.idle_hours === "number" ? <span>· idle {ws.idle_hours.toFixed(1)}h</span> : null}
                          {ws.expires_at && !ws.pinned ? <span>· expires {formatTS(ws.expires_at)}</span> : null}
                          {ws.disk_bytes ? <span>· {formatBytes(ws.disk_bytes)}</span> : null}
                        </div>
                      </div>

                      {!isBaseline ? (
                        <div className="row">
                          {confirmingWs ? (
                            <>
                              <label className="check-control" htmlFor={`force-ws-${ws.id}`}>
                                <input
                                  id={`force-ws-${ws.id}`}
                                  type="checkbox"
                                  checked={forceDeleteWs}
                                  onChange={(e) => setForceDeleteWs(e.target.checked)}
                                />
                                <span>Force</span>
                              </label>
                              <button
                                type="button"
                                className="btn btn-sm btn-danger-solid"
                                disabled={wsBusy || !onDeleteSandboxWorkspace}
                                onClick={() => {
                                  setConfirmDeleteWsId(null);
                                  void onDeleteSandboxWorkspace?.(ws.id, {
                                    force: forceDeleteWs,
                                    keep_branches: false,
                                  });
                                  setForceDeleteWs(false);
                                }}
                              >
                                Confirm Delete
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm"
                                disabled={wsBusy}
                                onClick={() => {
                                  setConfirmDeleteWsId(null);
                                  setForceDeleteWs(false);
                                }}
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <>
                              {onPinSandboxWorkspace ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={wsBusy}
                                  aria-label={`${ws.pinned ? "Unpin" : "Pin"} workspace ${ws.id}`}
                                  onClick={() => void onPinSandboxWorkspace(ws.id, !ws.pinned)}
                                >
                                  {ws.pinned ? "Unpin" : "Pin"}
                                </button>
                              ) : null}
                              {onExtendSandboxTTL ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={wsBusy}
                                  aria-label={`Extend TTL for workspace ${ws.id}`}
                                  onClick={() => void onExtendSandboxTTL(ws.id, 24)}
                                >
                                  +24h
                                </button>
                              ) : null}
                              {onDeleteSandboxWorkspace ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger-ghost"
                                  disabled={wsBusy || Boolean(ws.running)}
                                  aria-label={`Delete workspace ${ws.id}`}
                                  onClick={() => {
                                    setConfirmDeleteWsId(ws.id);
                                    setForceDeleteWs(false);
                                  }}
                                >
                                  <IconTrash className="icon-sm" />
                                  Delete
                                </button>
                              ) : null}
                            </>
                          )}
                        </div>
                      ) : null}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      ) : null}

      <section className="card" aria-labelledby="active-workdirs-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="active-workdirs-heading">Active Workdirs ({workdirs.length})</h2>
            <p className="muted">
              Dirty worktrees are protected from deletion unless Force is explicitly enabled.
            </p>
          </div>
        </div>

        {workdirs.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">
              <IconFolder className="icon-lg" />
            </span>
            <p className="empty-title">No active sandbox workdirs</p>
            <p className="empty-desc">
              Multi-repo workdirs created by MCP sessions or <code className="inline-code">graft-agent workdir</code>{" "}
              will appear here.
            </p>
          </div>
        ) : (
          <ul className="flat-list">
            {workdirs.map((wd) => {
              const wdBusy = busyKey === `wd:${wd.id}`;
              const confirmingWd = confirmDeleteWdId === wd.id;
              return (
                <li className="op-row" key={wd.id}>
                  <div className="op-summary">
                    <div className="flat-row-main">
                      <div className="op-head">
                        <code className="inline-code">{wd.id}</code>
                        {wd.purpose ? <strong>{wd.purpose}</strong> : null}
                        <span className="badge">mode: {wd.mode}</span>
                        {wd.pinned ? (
                          <span className="badge badge--ok">
                            <IconShield className="icon-sm" />
                            pinned
                          </span>
                        ) : null}
                        <span className="badge tabular">{formatBytes(wd.disk_bytes)}</span>
                      </div>
                      <div className="op-meta">
                        <span>created {formatTS(wd.created_at)}</span>
                        {wd.last_used_at ? <span>· used {formatTS(wd.last_used_at)}</span> : null}
                        {wd.expires_at && !wd.pinned ? <span>· expires {formatTS(wd.expires_at)}</span> : null}
                      </div>
                    </div>

                    <div className="row">
                      {confirmingWd ? (
                        <>
                          <label className="check-control" htmlFor={`force-wd-${wd.id}`}>
                            <input
                              id={`force-wd-${wd.id}`}
                              type="checkbox"
                              checked={forceDeleteWd}
                              onChange={(e) => setForceDeleteWd(e.target.checked)}
                            />
                            <span>Force</span>
                          </label>
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-solid"
                            disabled={wdBusy}
                            onClick={() => {
                              setConfirmDeleteWdId(null);
                              void onDeleteWorkdir(wd.id, { force: forceDeleteWd, keep_branches: false });
                              setForceDeleteWd(false);
                            }}
                          >
                            Confirm Delete
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={wdBusy}
                            onClick={() => {
                              setConfirmDeleteWdId(null);
                              setForceDeleteWd(false);
                            }}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          disabled={wdBusy}
                          aria-label={`Delete workdir ${wd.id}`}
                          onClick={() => {
                            setConfirmDeleteWdId(wd.id);
                            setForceDeleteWd(false);
                          }}
                        >
                          <IconTrash className="icon-sm" />
                          Delete Workdir
                        </button>
                      )}
                    </div>
                  </div>

                  {wd.worktrees && wd.worktrees.length > 0 ? (
                    <div className="workdir-sublist" aria-label={`Worktrees in ${wd.id}`}>
                      {wd.worktrees.map((wt) => {
                        const wtKey = `wt:${wd.id}:${wt.alias}`;
                        const wtBusy = busyKey === wtKey;
                        const confirmingWt = confirmDeleteWtKey === wtKey;
                        return (
                          <div className="workdir-subrow" key={wt.id || wt.alias}>
                            <div className="flat-row-main">
                              <div className="op-head">
                                <strong>{wt.alias}</strong>
                                <code className="inline-code">{wt.branch}</code>
                                <span className="badge">{wt.backend}</span>
                                {worktreeDirtyBadge(wt)}
                                {wt.pr_number ? (
                                  <span className="badge">
                                    PR #{wt.pr_number}
                                    {wt.pr_state ? ` (${wt.pr_state})` : ""}
                                  </span>
                                ) : null}
                                {wt.status ? (
                                  <span className="muted mono tabular">{formatBytes(wt.status.disk_bytes)}</span>
                                ) : null}
                              </div>
                              <div className="op-meta">
                                {wt.repo ? <span>{wt.repo}</span> : null}
                                {wt.base_sha ? <span>· base {wt.base_sha.slice(0, 8)}</span> : null}
                              </div>
                            </div>
                            <div className="row">
                              {confirmingWt ? (
                                <>
                                  <label className="check-control" htmlFor={`force-${wtKey}`}>
                                    <input
                                      id={`force-${wtKey}`}
                                      type="checkbox"
                                      checked={forceDeleteWt}
                                      onChange={(e) => setForceDeleteWt(e.target.checked)}
                                    />
                                    <span>Force</span>
                                  </label>
                                  <button
                                    type="button"
                                    className="btn btn-sm btn-danger-solid"
                                    disabled={wtBusy}
                                    onClick={() => {
                                      setConfirmDeleteWtKey(null);
                                      void onDeleteWorktree(wd.id, wt.alias, {
                                        force: forceDeleteWt,
                                        keep_branch: false,
                                      });
                                      setForceDeleteWt(false);
                                    }}
                                  >
                                    Confirm Remove
                                  </button>
                                  <button
                                    type="button"
                                    className="btn btn-sm"
                                    disabled={wtBusy}
                                    onClick={() => {
                                      setConfirmDeleteWtKey(null);
                                      setForceDeleteWt(false);
                                    }}
                                  >
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger-ghost"
                                  disabled={wtBusy}
                                  aria-label={`Remove worktree ${wt.alias}`}
                                  onClick={() => {
                                    setConfirmDeleteWtKey(wtKey);
                                    setForceDeleteWt(false);
                                  }}
                                >
                                  <IconTrash className="icon-sm" />
                                  Remove
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  ) : null}

                  {wd.ro_mounts && wd.ro_mounts.length > 0 ? (
                    <div className="chip-list" aria-label={`Read-only mounts in ${wd.id}`}>
                      {wd.ro_mounts.map((rm) => (
                        <span className="chip" key={rm.alias}>
                          RO: {rm.alias}@{rm.pinned_head_sha.slice(0, 8)}
                        </span>
                      ))}
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </section>
  );
}
