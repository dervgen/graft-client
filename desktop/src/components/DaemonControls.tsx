import type React from "react";
import type { PendingLocalApproval } from "../env";
import { IconRefresh, IconShield, IconWarning } from "../icons";
import type { AgentStatus } from "../types";

const HEALTH_CODE_LABELS: Record<string, string> = {
  "token-expiring-soon": "Device token expires soon. Run `graft-agent auth rotate` or re-pair.",
  "client-outdated": "A newer graft-agent release is recommended. Run `graft-agent update --check`.",
  "sandbox-degraded": "Sandbox is degraded or unsandboxed exec is enabled.",
  "clock-skew-high": "System clock skew is high relative to graft-console.",
  "captive-portal": "Network appears to intercept HTTPS/SSE traffic (captive portal).",
  "sse-buffered": "Proxy buffering detected on SSE stream.",
  "disk-low": "Local free disk space is low.",
  "auth-required": "Device authentication expired or was revoked. Re-pair with `graft-agent login`.",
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
          </div>
          <div className="approval-actions">
            <button
              type="button"
              className="btn"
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
