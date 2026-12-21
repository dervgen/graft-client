import type React from "react";
import type {
  CommandRunRecord,
  FileAccessRecord,
  PullRequestRecord,
  SessionRecord,
} from "../env";
import { formatTS, statusTone } from "../types";

export interface SessionsPanelProps {
  hidden: boolean;
  sessions: SessionRecord[];
}

export function SessionsPanel({ hidden, sessions }: SessionsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-sessions"
      className="tab-panel"
      hidden={hidden}
    >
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

export interface CommandsPanelProps {
  hidden: boolean;
  commands: CommandRunRecord[];
}

export function CommandsPanel({ hidden, commands }: CommandsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-commands"
      className="tab-panel"
      hidden={hidden}
    >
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
              {commands.map((c) => (
                <tr key={c.id}>
                  <td className="mono">{formatTS(c.finished_at)}</td>
                  <td>{c.runner || "local"}</td>
                  <td className="mono">{c.workspace_id || "—"}</td>
                  <td className="mono">{c.argv_preview || "—"}</td>
                  <td><span className={`badge badge--${statusTone(c.status)}`}>{c.status}</span></td>
                  <td className="mono">{c.exit_code ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export interface FilesPanelProps {
  hidden: boolean;
  files: FileAccessRecord[];
}

export function FilesPanel({ hidden, files }: FilesPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-files"
      className="tab-panel"
      hidden={hidden}
    >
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

export interface PullRequestsPanelProps {
  hidden: boolean;
  pullRequests: PullRequestRecord[];
}

export function PullRequestsPanel({ hidden, pullRequests }: PullRequestsPanelProps): React.JSX.Element {
  return (
    <div
      role="tabpanel"
      aria-labelledby="act-tab-prs"
      className="tab-panel"
      hidden={hidden}
    >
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
