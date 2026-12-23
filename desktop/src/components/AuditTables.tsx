import type React from "react";
import type {
  CommandRunRecord,
  FileAccessRecord,
  PullRequestRecord,
  SessionRecord,
} from "../env";
import { IconTrash } from "../icons";
import { formatTS, statusTone } from "../types";

export interface AuditClearProps {
  canClear?: boolean;
  confirmClear?: boolean;
  clearing?: boolean;
  onRequestClear?: () => void;
  onCancelClear?: () => void;
  onConfirmClear?: () => void;
}

function AuditClearBar({
  canClear = false,
  confirmClear = false,
  clearing = false,
  onRequestClear,
  onCancelClear,
  onConfirmClear,
}: AuditClearProps): React.JSX.Element | null {
  if (!onRequestClear || !onCancelClear || !onConfirmClear) return null;
  return (
    <div className="filter-bar">
      <span className="muted">
        {confirmClear
          ? "Permanently clears all local SQLite session, operation, command, file, and PR records."
          : "Local SQLite audit history (max 3 days retention)."}
      </span>
      {confirmClear ? (
        <div className="row">
          <button
            type="button"
            className="btn btn-danger-solid"
            disabled={clearing}
            onClick={onConfirmClear}
          >
            {clearing ? "Clearing..." : "Confirm Clear"}
          </button>
          <button
            type="button"
            className="btn"
            disabled={clearing}
            onClick={onCancelClear}
          >
            Cancel
          </button>
        </div>
      ) : (
        <button
          type="button"
          className="btn btn-danger-ghost"
          disabled={!canClear}
          onClick={onRequestClear}
        >
          <IconTrash className="icon-sm" />
          Clear
        </button>
      )}
    </div>
  );
}

export interface SessionsPanelProps extends AuditClearProps {
  hidden: boolean;
  sessions: SessionRecord[];
}

export function SessionsPanel({ hidden, sessions, ...clearProps }: SessionsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-sessions"
      className="tab-panel"
      hidden={hidden}
    >
      <AuditClearBar {...clearProps} />
      {sessions.length === 0 ? (
        <div className="empty-state">
          <p>No SQLite session records yet.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Session</th>
                <th>Workspace</th>
                <th>Repo</th>
                <th>Status</th>
                <th>Counts</th>
                <th>Last Active</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.session_id}>
                  <td className="mono">{s.session_id}</td>
                  <td className="mono">{s.workspace_id || "—"}</td>
                  <td>{s.repo || "—"}</td>
                  <td><span className={`badge badge--${statusTone(s.status)}`}>{s.status}</span></td>
                  <td className="mono">{s.op_count} ops / {s.cmd_count} cmd / {s.file_count} files / {s.pr_count} PRs</td>
                  <td className="mono">{formatTS(s.last_active_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export interface CommandsPanelProps extends AuditClearProps {
  hidden: boolean;
  commands: CommandRunRecord[];
}

export function CommandsPanel({ hidden, commands, ...clearProps }: CommandsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-commands"
      className="tab-panel"
      hidden={hidden}
    >
      <AuditClearBar {...clearProps} />
      {commands.length === 0 ? (
        <div className="empty-state">
          <p>No command runs recorded yet.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Finished</th>
                <th>Runner</th>
                <th>Workspace</th>
                <th>Command</th>
                <th>Status</th>
                <th>Exit</th>
              </tr>
            </thead>
            <tbody>
              {commands.map((c) => {
                const exitCode = c.exit_code ?? 0;
                return (
                  <tr key={c.id}>
                    <td className="mono">{formatTS(c.finished_at)}</td>
                    <td>{c.runner || "local"}</td>
                    <td className="mono">{c.workspace_id || "—"}</td>
                    <td className="mono">{c.argv_preview || "—"}</td>
                    <td><span className={`badge badge--${statusTone(c.status)}`}>{c.status}</span></td>
                    <td>
                      <span className={`badge ${exitCode === 0 ? "badge--ok" : "badge--danger"}`}>
                        {exitCode}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export interface FilesPanelProps extends AuditClearProps {
  hidden: boolean;
  files: FileAccessRecord[];
}

export function FilesPanel({ hidden, files, ...clearProps }: FilesPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-files"
      className="tab-panel"
      hidden={hidden}
    >
      <AuditClearBar {...clearProps} />
      {files.length === 0 ? (
        <div className="empty-state">
          <p>No file access records yet.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Kind</th>
                <th>Workspace</th>
                <th>Path</th>
              </tr>
            </thead>
            <tbody>
              {files.map((f) => (
                <tr key={f.id}>
                  <td className="mono">{formatTS(f.created_at)}</td>
                  <td>{f.access_kind}</td>
                  <td className="mono">{f.workspace_id || "—"}</td>
                  <td className="mono">{f.path}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export interface PullRequestsPanelProps extends AuditClearProps {
  hidden: boolean;
  pullRequests: PullRequestRecord[];
}

export function PullRequestsPanel({ hidden, pullRequests, ...clearProps }: PullRequestsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-prs"
      className="tab-panel"
      hidden={hidden}
    >
      <AuditClearBar {...clearProps} />
      {pullRequests.length === 0 ? (
        <div className="empty-state">
          <p>No pull request records yet.</p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Updated</th>
                <th>Repo</th>
                <th>PR</th>
                <th>Title</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {pullRequests.map((p) => (
                <tr key={p.id}>
                  <td className="mono">{formatTS(p.updated_at)}</td>
                  <td>{p.repo || "—"}</td>
                  <td className="mono">{p.pr_number ? `#${p.pr_number}` : "—"}</td>
                  <td>{p.title || "—"}</td>
                  <td><span className={`badge badge--${statusTone(p.status)}`}>{p.status}</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
