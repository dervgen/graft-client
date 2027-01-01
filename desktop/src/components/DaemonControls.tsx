import { useEffect } from "react";
import type React from "react";
import type { AgentIncident, DependencyHealth, PendingLocalApproval } from "../env";
import { IconActivity, IconAlertCircle, IconCheck, IconRefresh, IconShield, IconWarning } from "../icons";
import { formatDuration, formatTS, type AgentStatus } from "../types";

// Keys match graft-client/protocol/health.go (synced byte-for-byte with graft-server/internal/protocol/health.go).
const HEALTH_CODE_LABELS: Record<string, string> = {
  "not-paired": "Agent is not paired yet. Click Sign in with Browser below or run `graft-agent login`.",
  "console-unreachable": "Unable to reach graft-console. Run `graft-agent netcheck` to diagnose.",
  "sse-read-timeout": "SSE tunnel timed out without pings and is reconnecting.",
  "captive-portal": "Network appears to intercept HTTPS/SSE traffic (captive portal).",
  "clock-skew": "System clock skew exceeds 30s relative to graft-console.",
  "policy-stale": "Local policy revision lags behind graft-console and is resyncing.",
  "token-expiring-soon": "Device token expires soon. Click Rotate Token below or run `graft-agent auth rotate`.",
  "client-outdated": "A newer graft-agent release is recommended. Run `graft-agent update --check`.",
  "sandbox-degraded": "Sandbox is degraded or unsandboxed exec is enabled.",
  "relay-degraded": "Control-plane relay listener is reconnecting.",
  "worker-crash-loop": "Core worker entered crash-loop circuit breaker; run `graft-agent bugreport` or restart worker.",
  "worker-restarted": "Managed worker process restarted recently.",
  "binary-version-skew": "Running supervisor and worker binary versions differ; restart the daemon.",
  "console-post-failing": "Heartbeat/result POST requests to graft-console are failing despite SSE connectivity.",
  "github-degraded": "GitHub API or git remote operations are degraded (auth, rate-limit, SSO, or network).",
  "gitlab-degraded": "GitLab API or git remote operations are degraded (auth, rate-limit, or network).",
  "plugin-degraded": "One or more local MCP plugins are degraded, auth_failed, or in crash_loop.",
  "audit-db-degraded": "Local SQLite audit store failed integrity check and was quarantined; fallback JSONL is active.",
  "audit-db-large": "Local SQLite audit store (agent.db) exceeded the 96 MiB warning threshold; compact or prune before hitting the 128 MiB cap.",
  "disk-low": "Free disk space on the agent data directory is below 100 MiB.",
  "offline-events-pending": "Buffered offline incident events are waiting to sync to graft-console.",
  "auto-update-failed": "Automatic self-update failed or rolled back. Run `graft-agent update --status` for details.",
};

function depBadgeClass(status: string): string {
  const s = status.toLowerCase();
  if (s === "ok") return "badge badge--ok";
  if (s === "rate_limited" || s === "degraded") return "badge badge--warn";
  if (s === "auth_failed" || s === "crash_loop" || s === "unreachable" || s === "permission_denied") {
    return "badge badge--danger";
  }
  return "badge";
}

function incidentBadgeClass(severity: string): string {
  const s = severity.toLowerCase();
  if (s === "error" || s === "critical") return "badge badge--danger";
  if (s === "warn" || s === "warning") return "badge badge--warn";
  if (s === "info") return "badge badge--ok";
  return "badge";
}

export function HealthWarningsBanner({ warnings }: { warnings?: string[] }): React.JSX.Element | null {
  if (!warnings || warnings.length === 0) return null;
  return (
    <div className="banner banner--warn" role="alert" aria-label="Agent health warnings">
      <div className="banner-body daemon-warnings-body">
        <IconWarning />
        <div className="daemon-warnings-list">
          <strong>Health check warning{warnings.length > 1 ? "s" : ""}</strong>
          <ul>
            {warnings.map((code) => (
              <li key={code}>
                <code className="inline-code">{code}</code>{" "}
                <span>{HEALTH_CODE_LABELS[code] ?? "Run `graft-agent netcheck` for details."}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

export function DaemonToolbarActions({
  status,
  busy,
  restartingWorker = false,
  onTogglePause,
  onReload,
  onRestartWorker,
}: {
  status: AgentStatus;
  busy: boolean;
  restartingWorker?: boolean;
  onTogglePause: () => void;
  onReload: () => void;
  onRestartWorker?: (role: "core" | "exec") => void;
}): React.JSX.Element | null {
  if (!status.daemon) return null;
  const paused = Boolean(status.paused || status.state === "paused");
  const stateLabel = paused ? "Paused" : status.state || "online";
  return (
    <div className="daemon-toolbar" role="group" aria-label="Daemon controls">
      <span className={`badge ${paused || status.state === "auth_required" ? "badge--warn" : "badge--ok"}`}>
        {stateLabel}
      </span>
      <button type="button" className="btn" disabled={busy || restartingWorker} onClick={onTogglePause}>
        {paused ? "Resume" : "Pause"}
      </button>
      <button type="button" className="btn" disabled={busy || restartingWorker} onClick={onReload}>
        <IconRefresh className="icon-sm" />
        Reload
      </button>
      {onRestartWorker && status.supervised ? (
        <button
          type="button"
          className="btn"
          disabled={busy || restartingWorker}
          onClick={() => onRestartWorker("core")}
        >
          <IconRefresh className="icon-sm" />
          {restartingWorker ? "Restarting..." : "Restart Worker"}
        </button>
      ) : null}
    </div>
  );
}

export function DependencyHealthCard({
  dependencies,
}: {
  dependencies?: Record<string, DependencyHealth>;
}): React.JSX.Element {
  const entries = Object.entries(dependencies ?? {}).sort(([a], [b]) => a.localeCompare(b));
  const degradedCount = entries.filter(([, d]) => {
    const s = (d.status || "").toLowerCase();
    return s !== "" && s !== "ok" && s !== "not_configured" && s !== "unknown" && s !== "stopped";
  }).length;

  return (
    <section className="card" aria-labelledby="dep-health-heading">
      <div className="card-header">
        <div className="card-header-copy">
          <h2 id="dep-health-heading">Dependency Health Matrix</h2>
          <p className="muted">
            Live local health status for control-plane, Git hosts, MCP plugins, and local storage dependencies.
          </p>
        </div>
        <span className={degradedCount > 0 ? "badge badge--warn" : "badge badge--ok"}>
          {degradedCount > 0 ? `${degradedCount} degraded` : `${entries.length} tracked`}
        </span>
      </div>
      <div className="card-body">
        {entries.length === 0 ? (
          <div className="empty-state">
            <span className="empty-icon">
              <IconCheck className="icon-lg" />
            </span>
            <p className="empty-title">No dependency telemetry reported yet</p>
            <p className="empty-desc">
              Dependency statuses populate automatically as GitHub, GitLab, plugins, and console calls run.
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Dependency</th>
                  <th>Status</th>
                  <th>Error Class</th>
                  <th>Failures / Quota</th>
                  <th>Last OK / Since</th>
                </tr>
              </thead>
              <tbody>
                {entries.map(([key, dep]) => {
                  const retryLabel =
                    typeof dep.retry_after_ms === "number" && dep.retry_after_ms > 0
                      ? `retry ${formatDuration(dep.retry_after_ms)}`
                      : null;
                  const rateLabel =
                    typeof dep.rate_limit_remain === "number" ? `quota ${dep.rate_limit_remain}` : null;
                  const failuresLabel =
                    typeof dep.consecutive_failures === "number" && dep.consecutive_failures > 0
                      ? `${dep.consecutive_failures} fail`
                      : null;
                  const meta = [failuresLabel, rateLabel, retryLabel].filter(Boolean).join(" · ") || "—";
                  const ts = dep.status === "ok" ? dep.last_ok_at : dep.since || dep.last_ok_at;
                  return (
                    <tr key={key}>
                      <td>
                        <code className="inline-code">{key}</code>
                      </td>
                      <td>
                        <span className={depBadgeClass(dep.status)}>{dep.status}</span>
                      </td>
                      <td className="mono">{dep.error_class || "—"}</td>
                      <td className="mono tabular">{meta}</td>
                      <td className="mono tabular">{ts ? formatTS(ts) : "—"}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

export function LocalIncidentsCard({
  incidents,
  loading,
  error,
  canRestartWorker = false,
  restartingWorker = false,
  onRefresh,
  onRestartWorker,
}: {
  incidents: AgentIncident[];
  loading: boolean;
  error?: string;
  canRestartWorker?: boolean;
  restartingWorker?: boolean;
  onRefresh: () => void;
  onRestartWorker?: (role: "core" | "exec") => void;
}): React.JSX.Element {
  return (
    <section className="card" aria-labelledby="incidents-heading">
      <div className="card-header">
        <div className="card-header-copy">
          <h2 id="incidents-heading">Local Incidents Timeline ({incidents.length})</h2>
          <p className="muted">
            Redacted worker crash, hang, auth, and dependency transition records persisted locally.
          </p>
        </div>
        <div className="row">
          {canRestartWorker && onRestartWorker ? (
            <button
              type="button"
              className="btn btn-sm"
              disabled={restartingWorker}
              onClick={() => onRestartWorker("core")}
            >
              <IconRefresh className="icon-sm" />
              {restartingWorker ? "Restarting..." : "Restart Core Worker"}
            </button>
          ) : null}
          <button type="button" className="btn btn-sm" disabled={loading} onClick={onRefresh}>
            <IconRefresh className="icon-sm" />
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {error ? (
        <div className="card-body">
          <div className="banner banner--error" role="alert">
            <div className="banner-body">
              <IconAlertCircle className="icon-sm" />
              <span>{error}</span>
            </div>
          </div>
        </div>
      ) : null}

      {incidents.length === 0 ? (
        <div className="empty-state">
          <span className="empty-icon">
            <IconActivity className="icon-lg" />
          </span>
          <p className="empty-title">No local incidents recorded</p>
          <p className="empty-desc">
            Worker crashes, hang watchdog restarts, and dependency degradations will appear here.
          </p>
        </div>
      ) : (
        <ul className="flat-list">
          {incidents.map((inc) => (
            <li className="flat-row" key={inc.id}>
              <div className="flat-row-main">
                <div className="op-head">
                  <span className={incidentBadgeClass(inc.severity)}>{inc.severity}</span>
                  <strong>{inc.summary_code || inc.kind}</strong>
                  <code className="inline-code">{inc.kind}</code>
                  {inc.domain ? <span className="badge">{inc.domain}</span> : null}
                  {inc.error_class ? <span className="badge">{inc.error_class}</span> : null}
                  {typeof inc.repeat_count === "number" && inc.repeat_count > 1 ? (
                    <span className="badge badge--warn">x{inc.repeat_count}</span>
                  ) : null}
                </div>
                <div className="op-meta">
                  <span>{formatTS(inc.last_occurred_at || inc.occurred_at)}</span>
                  <span>· source={inc.source}</span>
                  <span>· {inc.id}</span>
                </div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function ApprovalPromptModal({
  approval,
  busy,
  onDecide,
}: {
  approval: PendingLocalApproval | null;
  busy: boolean;
  onDecide: (approvalId: string, decision: "allow" | "deny") => void;
}): React.JSX.Element | null {
  useEffect(() => {
    if (!approval || busy) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onDecide(approval.approval_id, "deny");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [approval, busy, onDecide]);

  if (!approval) return null;
  return (
    <div className="approval-backdrop" role="presentation">
      <div
        className="card approval-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="local-approval-title"
      >
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="local-approval-title" className="approval-title">
              <IconShield className="icon-sm" />
              Local Permission Approval Required
            </h2>
            <p className="muted">
              A remote tool call matched a local <code className="inline-code">ask</code> rule.
            </p>
          </div>
        </div>
        <div className="card-body approval-body">
          <p>{approval.summary}</p>
          <div className="row">
            <span className="muted">
              Tool: <code className="inline-code">{approval.tool}</code>
            </span>
            {approval.rule_action ? (
              <span className="muted">
                Action: <code className="inline-code">{approval.rule_action}</code>
              </span>
            ) : null}
            {approval.rule_target ? (
              <span className="muted">
                Target: <code className="inline-code">{approval.rule_target}</code>
              </span>
            ) : null}
            {approval.expires_at ? (
              <span className="muted">
                Expires: <code className="inline-code">{formatTS(approval.expires_at)}</code>
              </span>
            ) : null}
          </div>
          <div className="approval-actions">
            <button
              type="button"
              className="btn"
              autoFocus
              disabled={busy}
              onClick={() => onDecide(approval.approval_id, "deny")}
            >
              Deny
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => onDecide(approval.approval_id, "allow")}
            >
              Allow once
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
