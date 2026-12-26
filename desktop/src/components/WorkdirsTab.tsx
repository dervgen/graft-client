import { useState } from "react";
import type React from "react";
import type { PruneWorkdirsResult, StorageCapabilitiesResponse, WorkdirSummary, WorktreeSummary } from "../env";
import { IconAlertCircle, IconCheck, IconFolder, IconRefresh, IconShield, IconTrash, IconWarning } from "../icons";
import { formatBytes, formatTS } from "../types";

export type PruneScope = "expired" | "merged" | "clean" | "all";

export interface WorkdirsTabProps {
  workdirs: WorkdirSummary[];
  storageCaps: StorageCapabilitiesResponse | null;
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
  loading,
  busyKey,
  pruning,
  error,
  lastPruneResult,
  onRefresh,
  onDeleteWorkdir,
  onDeleteWorktree,
  onPrune,
}: WorkdirsTabProps): React.JSX.Element {
  const [pruneScope, setPruneScope] = useState<PruneScope>("expired");
  const [confirmDeleteWdId, setConfirmDeleteWdId] = useState<string | null>(null);
  const [forceDeleteWd, setForceDeleteWd] = useState(false);
  const [confirmDeleteWtKey, setConfirmDeleteWtKey] = useState<string | null>(null);
  const [forceDeleteWt, setForceDeleteWt] = useState(false);

  const totalDiskBytes = workdirs.reduce((acc, wd) => acc + (wd.disk_bytes || 0), 0);
  const caps = storageCaps?.capabilities;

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
