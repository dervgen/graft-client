import { useRef } from "react";
import type React from "react";
import type {
  CommandRunRecord,
  FileAccessRecord,
  LogEntry,
  OperationRecord,
  PullRequestRecord,
  SessionRecord,
} from "../env";
import {
  IconActivity,
  IconAlertCircle,
  IconCheck,
  IconChevron,
  IconRefresh,
  IconSearch,
  IconTerminal,
  IconTrash,
} from "../icons";
import {
  formatClock,
  formatDuration,
  formatJSONPreview,
  formatTS,
  levelTone,
  statusTone,
  type ActivityView,
} from "../types";
import {
  CommandsPanel,
  FilesPanel,
  PullRequestsPanel,
  SessionsPanel,
} from "./AuditTables";

export interface ActivityTabProps {
  activityView: ActivityView;
  operations: OperationRecord[];
  opsTotal: number;
  opsPath: string;
  sessions: SessionRecord[];
  sessionsTotal: number;
  commands: CommandRunRecord[];
  commandsTotal: number;
  fileAccesses: FileAccessRecord[];
  filesTotal: number;
  pullRequests: PullRequestRecord[];
  prsTotal: number;
  opsQuery: string;
  opsStatus: string;
  expandedOpId: string | null;
  confirmClearOps: boolean;
  clearingOps: boolean;
  logs: LogEntry[];
  logsTotal: number;
  logsPath: string;
  logLevel: string;
  logQuery: string;
  confirmClearLogs: boolean;
  clearingLogs: boolean;
  autoRefresh: boolean;
  lastActivityAt: number | null;
  loadingActivity: boolean;
  onChangeAutoRefresh: (next: boolean) => void;
  onRefresh: () => void;
  onSelectActivityView: (view: ActivityView) => void;
  onChangeOpsQuery: (q: string) => void;
  onChangeOpsStatus: (s: string) => void;
  onToggleExpandOp: (id: string | null) => void;
  onSetConfirmClearOps: (v: boolean) => void;
  onConfirmClearOps: () => void;
  onChangeLogQuery: (q: string) => void;
  onChangeLogLevel: (l: string) => void;
  onSetConfirmClearLogs: (v: boolean) => void;
  onConfirmClearLogs: () => void;
}

export function ActivityTab({
  activityView,
  operations,
  opsTotal,
  opsPath,
  sessions,
  sessionsTotal,
  commands,
  commandsTotal,
  fileAccesses,
  filesTotal,
  pullRequests,
  prsTotal,
  opsQuery,
  opsStatus,
  expandedOpId,
  confirmClearOps,
  clearingOps,
  logs,
  logsTotal,
  logsPath,
  logLevel,
  logQuery,
  confirmClearLogs,
  clearingLogs,
  autoRefresh,
  lastActivityAt,
  loadingActivity,
  onChangeAutoRefresh,
  onRefresh,
  onSelectActivityView,
  onChangeOpsQuery,
  onChangeOpsStatus,
  onToggleExpandOp,
  onSetConfirmClearOps,
  onConfirmClearOps,
  onChangeLogQuery,
  onChangeLogLevel,
  onSetConfirmClearLogs,
  onConfirmClearLogs,
}: ActivityTabProps): React.JSX.Element {
  const activityTabRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const hasOpsFilter = Boolean(opsQuery.trim() || opsStatus);
  const hasLogsFilter = Boolean(logQuery.trim() || logLevel);
  const hasAuditRecords = opsTotal + sessionsTotal + commandsTotal + filesTotal + prsTotal > 0;

  const auditClearProps = {
    canClear: hasAuditRecords,
    confirmClear: confirmClearOps,
    clearing: clearingOps,
    onRequestClear: () => onSetConfirmClearOps(true),
    onCancelClear: () => onSetConfirmClearOps(false),
    onConfirmClear: onConfirmClearOps,
  };

  const handleActivityTabKeyDown = (ev: React.KeyboardEvent, idx: number) => {
    const views: ActivityView[] = ["operations", "sessions", "commands", "files", "prs", "logs"];
    let nextIdx = -1;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") nextIdx = (idx + 1) % views.length;
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") nextIdx = (idx - 1 + views.length) % views.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = views.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      onSelectActivityView(views[nextIdx]!);
      activityTabRefs.current[nextIdx]?.focus();
    }
  };

  return (
    <div className="view-enter skeleton-stack">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>Activity &amp; Logs</h1>
          <p className="page-desc">
            Redacted locally before hitting disk. CLI equivalents:{" "}
            <code className="inline-code">graft-agent history</code> and{" "}
            <code className="inline-code">graft-agent logs</code>.
          </p>
        </div>
        <div className="page-actions">
          <label className="check-control" htmlFor="opt-autorefresh">
            <input
              id="opt-autorefresh"
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => onChangeAutoRefresh(e.target.checked)}
            />
            <span>Auto-refresh (3s)</span>
          </label>
          <button type="button" className="btn" disabled={loadingActivity} onClick={onRefresh}>
            <IconRefresh className="icon-sm" />
            Refresh
          </button>
        </div>
      </header>

      <div className="card">
        <div className="tablist" role="tablist" aria-label="Activity views">
          <button
            ref={(el) => {
              activityTabRefs.current[0] = el;
            }}
            id="act-tab-ops"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "operations"}
            tabIndex={activityView === "operations" ? 0 : -1}
            onClick={() => onSelectActivityView("operations")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 0)}
          >
            <IconActivity className="icon-sm" />
            <span>Operations</span>
            <span className="nav-count">{opsTotal}</span>
          </button>
          <button
            ref={(el) => {
              activityTabRefs.current[1] = el;
            }}
            id="act-tab-sessions"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "sessions"}
            tabIndex={activityView === "sessions" ? 0 : -1}
            onClick={() => onSelectActivityView("sessions")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 1)}
          >
            <span>Sessions</span>
            <span className="nav-count">{sessionsTotal}</span>
          </button>
          <button
            ref={(el) => {
              activityTabRefs.current[2] = el;
            }}
            id="act-tab-commands"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "commands"}
            tabIndex={activityView === "commands" ? 0 : -1}
            onClick={() => onSelectActivityView("commands")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 2)}
          >
            <span>Commands</span>
            <span className="nav-count">{commandsTotal}</span>
          </button>
          <button
            ref={(el) => {
              activityTabRefs.current[3] = el;
            }}
            id="act-tab-files"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "files"}
            tabIndex={activityView === "files" ? 0 : -1}
            onClick={() => onSelectActivityView("files")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 3)}
          >
            <span>Files</span>
            <span className="nav-count">{filesTotal}</span>
          </button>
          <button
            ref={(el) => {
              activityTabRefs.current[4] = el;
            }}
            id="act-tab-prs"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "prs"}
            tabIndex={activityView === "prs" ? 0 : -1}
            onClick={() => onSelectActivityView("prs")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 4)}
          >
            <span>PRs</span>
            <span className="nav-count">{prsTotal}</span>
          </button>
          <button
            ref={(el) => {
              activityTabRefs.current[5] = el;
            }}
            id="act-tab-logs"
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={activityView === "logs"}
            tabIndex={activityView === "logs" ? 0 : -1}
            onClick={() => onSelectActivityView("logs")}
            onKeyDown={(e) => handleActivityTabKeyDown(e, 5)}
          >
            <IconTerminal className="icon-sm" />
            <span>Agent Logs</span>
            <span className="nav-count">{logsTotal}</span>
          </button>
        </div>

        {/* Operations Panel */}
        <div
          role="tabpanel"
          aria-labelledby="act-tab-ops"
          className="tab-panel"
          hidden={activityView !== "operations"}
        >
          <search aria-label="Filter operations">
            <div className="filter-bar">
              <div className="search-wrap">
                <label htmlFor="ops-query" className="visually-hidden">
                  Filter operations by tool, session, call ID, repo, or argv
                </label>
                <IconSearch className="icon-sm search-icon" />
                <input
                  id="ops-query"
                  type="search"
                  placeholder="Filter tool, session, call_id, repo, argv..."
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={opsQuery}
                  onChange={(e) => onChangeOpsQuery(e.target.value)}
                />
              </div>
              <label htmlFor="ops-status" className="visually-hidden">
                Status filter
              </label>
              <select
                id="ops-status"
                className="filter-select"
                value={opsStatus}
                onChange={(e) => onChangeOpsStatus(e.target.value)}
              >
                <option value="">All statuses</option>
                <option value="ok">ok</option>
                <option value="completed">completed</option>
                <option value="error">error</option>
                <option value="killed">killed</option>
              </select>
              {hasOpsFilter ? (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    onChangeOpsQuery("");
                    onChangeOpsStatus("");
                  }}
                >
                  Reset
                </button>
              ) : null}
              {confirmClearOps ? (
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-danger-solid"
                    disabled={clearingOps}
                    onClick={onConfirmClearOps}
                  >
                    {clearingOps ? "Clearing..." : "Confirm Clear"}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={clearingOps}
                    onClick={() => onSetConfirmClearOps(false)}
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn btn-danger-ghost"
                  disabled={!hasAuditRecords}
                  onClick={() => onSetConfirmClearOps(true)}
                >
                  <IconTrash className="icon-sm" />
                  Clear
                </button>
              )}
            </div>
          </search>

          <div className="file-meta-bar">
            <span>
              {opsPath ? (
                <>
                  Source: <code className="inline-code">{opsPath}</code>
                </>
              ) : (
                "Local operations.jsonl"
              )}
            </span>
            <span className="tabular">
              Showing {operations.length} of {opsTotal}
              {lastActivityAt ? ` · Updated ${formatClock(lastActivityAt)}` : ""}
            </span>
          </div>

          {operations.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">
                <IconActivity className="icon-lg" />
              </span>
              <p className="empty-title">
                {hasOpsFilter ? "No matching operations" : "No operations recorded yet"}
              </p>
              <p className="empty-desc">
                {hasOpsFilter
                  ? "Try broadening your search query or clearing the status filter."
                  : "Tool calls, pairing events, and config updates appear here automatically."}
              </p>
              {hasOpsFilter ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    onChangeOpsQuery("");
                    onChangeOpsStatus("");
                  }}
                >
                  Clear filters
                </button>
              ) : null}
            </div>
          ) : (
            <div>
              {operations.map((op) => {
                const expanded = expandedOpId === op.id;
                const detailId = `op-detail-${op.id}`;
                const title = op.tool ? `${op.event}: ${op.tool}` : op.event;
                const tone = op.is_error ? "danger" : statusTone(op.status);
                const dur = formatDuration(op.duration_ms);
                const hasDetails = Boolean(
                  op.argv_preview ||
                    op.args_preview ||
                    op.result_preview ||
                    (op.accessed_paths && op.accessed_paths.length > 0) ||
                    op.session_id ||
                    op.action ||
                    op.sandbox_tier,
                );
                return (
                  <div className="op-row" key={op.id}>
                    <div className="op-summary">
                      <div className="flat-row-main">
                        <div className="op-head">
                          <span className={`badge badge--${tone}`}>
                            {tone === "ok" ? (
                              <IconCheck className="icon-sm" />
                            ) : tone === "danger" ? (
                              <IconAlertCircle className="icon-sm" />
                            ) : null}
                            {op.status}
                          </span>
                          <span className="op-title">{title}</span>
                          {dur ? <span className="muted mono tabular">{dur}</span> : null}
                          {op.risk_tier ? <span className="badge">Tier {op.risk_tier}</span> : null}
                          {typeof op.exit_code === "number" ? (
                            <span className={`badge ${op.exit_code === 0 ? "badge--ok" : "badge--danger"}`}>
                              exit {op.exit_code}
                            </span>
                          ) : null}
                        </div>
                        <div className="op-meta">
                          <span>{formatTS(op.timestamp)}</span>
                          {op.repo ? <span>· {op.repo}</span> : null}
                          {op.workspace_id ? <span>· ws={op.workspace_id}</span> : null}
                          {op.call_id ? <span>· {op.call_id}</span> : null}
                          {op.error_code ? <span>· {op.error_code}</span> : null}
                        </div>
                      </div>
                      {hasDetails ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-ghost"
                          aria-expanded={expanded}
                          aria-controls={detailId}
                          aria-label={`${expanded ? "Hide" : "Show"} details for ${title}`}
                          onClick={() => onToggleExpandOp(expanded ? null : op.id)}
                        >
                          <IconChevron className={`icon-sm op-chevron ${expanded ? "op-chevron--open" : ""}`} />
                          {expanded ? "Hide" : "Details"}
                        </button>
                      ) : null}
                    </div>
                    {hasDetails && expanded ? (
                      <div id={detailId} className="op-details">
                        {op.argv_preview ? (
                          <div>
                            <div className="op-detail-label">Command (argv)</div>
                            <pre className="code-block">{op.argv_preview}</pre>
                          </div>
                        ) : null}
                        {op.args_preview ? (
                          <div>
                            <div className="op-detail-label">Arguments (redacted)</div>
                            <pre className="code-block">{formatJSONPreview(op.args_preview)}</pre>
                          </div>
                        ) : null}
                        {op.result_preview ? (
                          <div>
                            <div className="op-detail-label">Result Preview (redacted)</div>
                            <pre className="code-block">{op.result_preview}</pre>
                          </div>
                        ) : null}
                        {op.accessed_paths && op.accessed_paths.length > 0 ? (
                          <div>
                            <div className="op-detail-label">Accessed Paths</div>
                            <div className="chip-list">
                              {op.accessed_paths.map((p) => (
                                <span key={p} className="chip">
                                  {p}
                                </span>
                              ))}
                            </div>
                          </div>
                        ) : null}
                        {op.session_id || op.action || op.sandbox_tier ? (
                          <div className="row">
                            {op.session_id ? (
                              <span className="muted">
                                session: <code className="inline-code">{op.session_id}</code>
                              </span>
                            ) : null}
                            {op.action ? (
                              <span className="muted">
                                action: <code className="inline-code">{op.action}</code>
                              </span>
                            ) : null}
                            {op.sandbox_tier ? (
                              <span className="muted">
                                sandbox: <code className="inline-code">{op.sandbox_tier}</code>
                              </span>
                            ) : null}
                          </div>
                        ) : null}
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Logs Panel */}
        <div
          role="tabpanel"
          aria-labelledby="act-tab-logs"
          className="tab-panel"
          hidden={activityView !== "logs"}
        >
          <search aria-label="Filter agent logs">
            <div className="filter-bar">
              <div className="search-wrap">
                <label htmlFor="log-query" className="visually-hidden">
                  Search log message or attributes
                </label>
                <IconSearch className="icon-sm search-icon" />
                <input
                  id="log-query"
                  type="search"
                  placeholder="Search log message or attributes..."
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  value={logQuery}
                  onChange={(e) => onChangeLogQuery(e.target.value)}
                />
              </div>
              <label htmlFor="log-level" className="visually-hidden">
                Log level filter
              </label>
              <select
                id="log-level"
                className="filter-select"
                value={logLevel}
                onChange={(e) => onChangeLogLevel(e.target.value)}
              >
                <option value="">All levels</option>
                <option value="debug">debug+</option>
                <option value="info">info+</option>
                <option value="warn">warn+</option>
                <option value="error">error</option>
              </select>
              {hasLogsFilter ? (
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => {
                    onChangeLogQuery("");
                    onChangeLogLevel("");
                  }}
                >
                  Reset
                </button>
              ) : null}
              {confirmClearLogs ? (
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-danger-solid"
                    disabled={clearingLogs}
                    onClick={onConfirmClearLogs}
                  >
                    {clearingLogs ? "Clearing..." : "Confirm Clear"}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={clearingLogs}
                    onClick={() => onSetConfirmClearLogs(false)}
                  >
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn btn-danger-ghost"
                  disabled={logsTotal === 0}
                  onClick={() => onSetConfirmClearLogs(true)}
                >
                  <IconTrash className="icon-sm" />
                  Clear
                </button>
              )}
            </div>
          </search>

          <div className="file-meta-bar">
            <span>
              {logsPath ? (
                <>
                  Source: <code className="inline-code">{logsPath}</code>
                </>
              ) : (
                "Local agent.log"
              )}
            </span>
            <span className="tabular">
              Showing {logs.length} of {logsTotal}
              {lastActivityAt ? ` · Updated ${formatClock(lastActivityAt)}` : ""}
            </span>
          </div>

          {logs.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">
                <IconTerminal className="icon-lg" />
              </span>
              <p className="empty-title">
                {hasLogsFilter ? "No matching log entries" : "No log entries yet"}
              </p>
              <p className="empty-desc">
                {hasLogsFilter
                  ? "Try selecting a lower log level or clearing your search query."
                  : "Structured runtime logs from graft-agent will stream here."}
              </p>
              {hasLogsFilter ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    onChangeLogQuery("");
                    onChangeLogLevel("");
                  }}
                >
                  Clear filters
                </button>
              ) : null}
            </div>
          ) : (
            <div className="log-viewer" role="log" aria-label="Agent structured logs">
              {logs.map((entry, idx) => {
                const tone = levelTone(entry.level);
                return (
                  <div className="log-row" key={`${entry.time}-${idx}`}>
                    <span className="log-ts">{formatTS(entry.time)}</span>
                    <span className={`badge badge--level badge--${tone}`}>{entry.level.toUpperCase()}</span>
                    <div className="log-content">
                      <span className="log-msg">{entry.msg}</span>
                      {entry.attrs && Object.keys(entry.attrs).length > 0 ? (
                        <code className="log-attrs">{JSON.stringify(entry.attrs)}</code>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <SessionsPanel hidden={activityView !== "sessions"} sessions={sessions} {...auditClearProps} />
        <CommandsPanel hidden={activityView !== "commands"} commands={commands} {...auditClearProps} />
        <FilesPanel hidden={activityView !== "files"} files={fileAccesses} {...auditClearProps} />
        <PullRequestsPanel hidden={activityView !== "prs"} pullRequests={pullRequests} {...auditClearProps} />
      </div>
    </div>
  );
}
