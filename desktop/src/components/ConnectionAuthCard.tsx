import { useEffect, useState } from "react";
import type React from "react";
import type { PairingSnapshot } from "../env";
import {
  IconAlertCircle,
  IconArrowRight,
  IconCheck,
  IconCopy,
  IconKey,
  IconRefresh,
  IconShield,
  IconWarning,
} from "../icons";
import { formatTS, validateExternalBrowserURL, type AgentStatus } from "../types";

export interface ConnectionAuthCardProps {
  status: AgentStatus;
  consoleURL: string;
  agentName: string;
  pairing: PairingSnapshot;
  busy: boolean;
  copiedKey: string;
  onCopy: (key: string, value: string) => void;
  onStartPair: () => void;
  onPairAuthKey: (authKey: string, ephemeral: boolean) => void;
  onCancelPair: () => void;
  onOpenBrowser: (url: string) => void;
  onConnect: () => void;
  onDisconnect: () => void;
  onRotateToken: () => void;
  onLogout: () => void;
}

function formatCountdown(expiresAt?: string, nowMs?: number): string {
  if (!expiresAt) return "";
  const target = new Date(expiresAt).getTime();
  if (Number.isNaN(target)) return "";
  const secs = Math.max(0, Math.floor((target - (nowMs ?? Date.now())) / 1000));
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function tunnelBadge(status: AgentStatus): { tone: "ok" | "warn" | "danger" | "neutral"; label: string } {
  if (status.daemon) {
    if (status.paused || status.state === "paused") return { tone: "warn", label: "Paused" };
    if (status.state === "auth_required") return { tone: "danger", label: "Auth required" };
    if (status.state === "quota_exceeded") return { tone: "danger", label: "Quota exceeded" };
    if (status.state === "online") return { tone: "ok", label: "Online" };
    return { tone: "warn", label: status.state || "Connecting" };
  }
  const ts = status.tunnel_state || "stopped";
  if (ts === "online") return { tone: "ok", label: "Online" };
  if (ts === "connecting" || ts === "starting") return { tone: "warn", label: "Connecting" };
  if (ts === "auth_required") return { tone: "danger", label: "Auth required" };
  if (ts === "quota_exceeded") return { tone: "danger", label: "Quota exceeded" };
  if (ts === "error") return { tone: "danger", label: "Error" };
  if (status.external_tunnel_active) return { tone: "ok", label: "External CLI active" };
  return { tone: "neutral", label: "Disconnected" };
}

export function ConnectionAuthCard({
  status,
  consoleURL,
  agentName,
  pairing,
  busy,
  copiedKey,
  onCopy,
  onStartPair,
  onPairAuthKey,
  onCancelPair,
  onOpenBrowser,
  onConnect,
  onDisconnect,
  onRotateToken,
  onLogout,
}: ConnectionAuthCardProps): React.JSX.Element {
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [authKey, setAuthKey] = useState("");
  const [ephemeral, setEphemeral] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const isPending = pairing.state === "pending";
  const hasServerURL = Boolean(consoleURL.trim());
  const effectiveState = status.daemon ? status.state : status.tunnel_state;
  const effectiveError = status.daemon ? status.last_error : status.tunnel_error;
  const needsRepair =
    status.paired && (effectiveState === "auth_required" || effectiveState === "quota_exceeded");
  const badge = tunnelBadge(status);

  useEffect(() => {
    if (!isPending) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [isPending]);

  useEffect(() => {
    if (!status.paired) {
      setConfirmLogout(false);
    }
  }, [status.paired]);

  const countdown = isPending ? formatCountdown(pairing.expires_at, nowMs) : "";
  const safeBrowserURL =
    pairing.verification_uri && validateExternalBrowserURL(pairing.verification_uri) === null
      ? pairing.verification_uri
      : null;

  const submitAuthKey = (ev: React.FormEvent) => {
    ev.preventDefault();
    const trimmed = authKey.trim();
    if (!trimmed) return;
    setAuthKey("");
    onPairAuthKey(trimmed, ephemeral);
  };

  return (
    <section className="card" aria-labelledby="account-pairing-heading">
      <div className="card-header">
        <div className="card-header-copy">
          <h2 id="account-pairing-heading">Account &amp; Tunnel Session</h2>
          <p className="muted">
            Sign in with Device Code (browser approval) or a pre-auth key (<code className="inline-code">gkey1_*</code>).
            Credentials stay stored locally with <code className="inline-code">0600</code> permissions.
          </p>
        </div>
        {status.paired ? (
          <span className={`badge badge--${badge.tone}`}>
            {badge.tone === "ok" ? <IconCheck className="icon-sm" /> : badge.tone === "danger" ? <IconAlertCircle className="icon-sm" /> : null}
            {badge.label}
          </span>
        ) : null}
      </div>

      <div className="card-body">
        {needsRepair ? (
          <div className="banner banner--error" role="alert">
            <div className="banner-body">
              <IconAlertCircle />
              <span>
                {effectiveState === "quota_exceeded"
                  ? "Online session quota reached or trial expired. Upgrade your plan or disconnect another device."
                  : "Device credentials were rejected or revoked by graft-console. Sign in again to reconnect."}
                {effectiveError ? ` (${effectiveError})` : ""}
              </span>
            </div>
            <div className="banner-actions">
              <button type="button" className="btn btn-sm btn-primary" disabled={busy || !hasServerURL} onClick={onStartPair}>
                Re-pair Device
              </button>
            </div>
          </div>
        ) : null}

        {isPending ? (
          <div className="pair-code-box" role="status" aria-live="polite">
            <div className="pair-code-header">
              <div>
                <p className="kv-label">Enter this code in graft-console to approve {pairing.agent_name || agentName || "this device"}:</p>
                <div className="pair-code-value mono">{pairing.user_code}</div>
              </div>
              {countdown ? <span className="badge badge--warn tabular">Expires in {countdown}</span> : null}
            </div>
            <div className="auth-actions">
              {pairing.user_code ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onCopy("pairing code", pairing.user_code!)}
                >
                  {copiedKey === "pairing code" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
                  Copy Code
                </button>
              ) : null}
              {safeBrowserURL ? (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => onOpenBrowser(safeBrowserURL)}
                >
                  Open in Browser
                  <IconArrowRight className="icon-sm" />
                </button>
              ) : null}
              <button type="button" className="btn btn-sm btn-ghost" disabled={busy} onClick={onCancelPair}>
                Cancel
              </button>
            </div>
            {pairing.verification_uri ? (
              <p className="muted">
                Approval URL: <code className="inline-code">{pairing.verification_uri}</code>
              </p>
            ) : null}
          </div>
        ) : null}

        {!isPending && (pairing.state === "denied" || pairing.state === "expired" || pairing.state === "error") && pairing.error ? (
          <div className="banner banner--warn" role="alert">
            <div className="banner-body">
              <IconWarning />
              <span>
                Previous pairing {pairing.state}: {pairing.error}
              </span>
            </div>
          </div>
        ) : null}

        {!status.paired && !isPending ? (
          <>
            <div className="auth-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || !hasServerURL}
                onClick={onStartPair}
              >
                <IconShield className="icon-sm" />
                {busy ? "Starting..." : "Sign in with Browser"}
              </button>
              {!hasServerURL ? (
                <span className="muted">Enter a Server URL below first (e.g. https://graft.example.com).</span>
              ) : null}
            </div>

            <details className="auth-key-disclosure">
              <summary className="muted">Use a headless pre-auth key (gkey1_*)</summary>
              <form className="auth-key-form" onSubmit={submitAuthKey}>
                <div className="field">
                  <label htmlFor="pair-auth-key" className="field-label">Pre-auth Key</label>
                  <input
                    id="pair-auth-key"
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="gkey1_..."
                    value={authKey}
                    onChange={(e) => setAuthKey(e.target.value)}
                  />
                </div>
                <div className="auth-actions">
                  <label className="check-control" htmlFor="pair-ephemeral">
                    <input
                      id="pair-ephemeral"
                      type="checkbox"
                      checked={ephemeral}
                      onChange={(e) => setEphemeral(e.target.checked)}
                    />
                    <span>Register as ephemeral device</span>
                  </label>
                  <button
                    type="submit"
                    className="btn btn-sm"
                    disabled={busy || !hasServerURL || !authKey.trim()}
                  >
                    <IconKey className="icon-sm" />
                    Pair with Key
                  </button>
                </div>
              </form>
            </details>
          </>
        ) : null}

        {status.paired ? (
          <div className="auth-paired-row">
            <div className="auth-paired-meta">
              <span className="muted">
                Console: <code className="inline-code">{status.console_url || consoleURL || "unset"}</code>
              </span>
              {status.connected_since ? (
                <span className="muted">
                  Connected since: <code className="inline-code">{formatTS(status.connected_since)}</code>
                </span>
              ) : null}
              {status.token_expires_at ? (
                <span className="muted">
                  Token expires: <code className="inline-code">{formatTS(status.token_expires_at)}</code>
                </span>
              ) : null}
              {!status.daemon && status.tunnel_error && !needsRepair ? (
                <span className="field-error">{status.tunnel_error}</span>
              ) : null}
            </div>
            <div className="auth-actions">
              {!status.daemon ? (
                status.tunnel_running ? (
                  <button type="button" className="btn btn-sm" disabled={busy} onClick={onDisconnect}>
                    Disconnect
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={busy || Boolean(status.external_tunnel_active)}
                    title={
                      status.external_tunnel_active
                        ? "Another graft-agent CLI or daemon process holds the local lock."
                        : "Open outbound HTTPS tunnel to graft-console."
                    }
                    onClick={onConnect}
                  >
                    Connect
                  </button>
                )
              ) : null}
              <button type="button" className="btn btn-sm" disabled={busy} onClick={onRotateToken}>
                <IconRefresh className="icon-sm" />
                Rotate Token
              </button>
              {confirmLogout ? (
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-sm btn-danger-solid"
                    disabled={busy}
                    onClick={() => {
                      setConfirmLogout(false);
                      onLogout();
                    }}
                  >
                    Confirm Sign Out
                  </button>
                  <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setConfirmLogout(false)}>
                    Cancel
                  </button>
                </div>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm btn-danger-ghost"
                  disabled={busy}
                  onClick={() => setConfirmLogout(true)}
                >
                  Sign Out
                </button>
              )}
            </div>
          </div>
        ) : null}
      </div>
    </section>
  );
}
