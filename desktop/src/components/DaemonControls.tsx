import { useEffect } from "react";
import type React from "react";
import type { PendingLocalApproval } from "../env";
import { IconRefresh, IconShield, IconWarning } from "../icons";
import { formatTS, type AgentStatus } from "../types";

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
  "disk-low": "Free disk space on the agent data directory is below 100 MiB.",
  "offline-events-pending": "Buffered offline incident events are waiting to sync to graft-console.",
  "auto-update-failed": "Automatic self-update failed or rolled back. Run `graft-agent update --status` for details.",
};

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
  onTogglePause,
  onReload,
}: {
  status: AgentStatus;
  busy: boolean;
  onTogglePause: () => void;
  onReload: () => void;
}): React.JSX.Element | null {
  if (!status.daemon) return null;
  const paused = Boolean(status.paused || status.state === "paused");
  const stateLabel = paused ? "Paused" : status.state || "online";
  return (
    <div className="daemon-toolbar" role="group" aria-label="Daemon controls">
      <span className={`badge ${paused || status.state === "auth_required" ? "badge--warn" : "badge--ok"}`}>
        {stateLabel}
      </span>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={onTogglePause}>
        {paused ? "Resume" : "Pause"}
      </button>
      <button type="button" className="btn btn-sm" disabled={busy} onClick={onReload}>
        <IconRefresh className="icon-sm" />
        Reload
      </button>
    </div>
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
