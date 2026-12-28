import type React from "react";
import type { AgentConfig, AgentIncident, PairingSnapshot } from "../env";
import {
  IconActivity,
  IconArrowRight,
  IconCheck,
  IconCopy,
  IconFolder,
  IconKey,
  IconMonitor,
  IconMoon,
  IconRefresh,
  IconShield,
  IconSun,
  IconTerminal,
  IconWarning,
} from "../icons";
import {
  PALETTE_OPTIONS,
  type ActivityView,
  type AgentStatus,
  type ColorPalette,
  type Tab,
  type ThemePreference,
} from "../types";
import { ConnectionAuthCard } from "./ConnectionAuthCard";
import {
  DaemonToolbarActions,
  DependencyHealthCard,
  LocalIncidentsCard,
} from "./DaemonControls";
import { NodeLabelsEditor } from "./NodeLabelsEditor";

export interface OverviewTabProps {
  status: AgentStatus;
  cfg: AgentConfig;
  cfgErrors: Record<string, string>;
  pairing: PairingSnapshot;
  incidents: AgentIncident[];
  incidentsLoading: boolean;
  incidentsError: string;
  daemonBusy: boolean;
  restartingWorker: boolean;
  authBusy: boolean;
  refreshing: boolean;
  saving: boolean;
  copiedKey: string;
  theme: ThemePreference;
  palette: ColorPalette;
  systemDark: boolean;
  onRefresh: () => void;
  onRefreshIncidents: () => void;
  onToggleDaemonPause: () => void;
  onReloadDaemon: () => void;
  onRestartWorker: (role: "core" | "exec") => void;
  onCopy: (key: string, value: string) => void;
  onNavigateTab: (tab: Tab, activityView?: ActivityView) => void;
  onStartPair: () => void;
  onPairAuthKey: (authKey: string, ephemeral: boolean) => void;
  onCancelPair: () => void;
  onOpenBrowser: (url: string) => void;
  onConnectTunnel: () => void;
  onDisconnectTunnel: () => void;
  onRotateToken: () => void;
  onLogout: () => void;
  onChangeCfg: (next: AgentConfig) => void;
  onClearCfgError: (key: string) => void;
  onSaveConfig: (next: AgentConfig, message?: string) => void;
  onRejectRTCViewers?: () => void;
  rtcBusy?: boolean;
  onChangeTheme: (theme: ThemePreference) => void;
  onChangePalette: (palette: ColorPalette) => void;
}

export function OverviewTab({
  status,
  cfg,
  cfgErrors,
  pairing,
  incidents,
  incidentsLoading,
  incidentsError,
  daemonBusy,
  restartingWorker,
  authBusy,
  refreshing,
  saving,
  copiedKey,
  theme,
  palette,
  systemDark,
  onRefresh,
  onRefreshIncidents,
  onToggleDaemonPause,
  onReloadDaemon,
  onRestartWorker,
  onCopy,
  onNavigateTab,
  onStartPair,
  onPairAuthKey,
  onCancelPair,
  onOpenBrowser,
  onConnectTunnel,
  onDisconnectTunnel,
  onRotateToken,
  onLogout,
  onChangeCfg,
  onClearCfgError,
  onSaveConfig,
  onRejectRTCViewers,
  rtcBusy = false,
  onChangeTheme,
  onChangePalette,
}: OverviewTabProps): React.JSX.Element {
  return (
    <div className="view-enter skeleton-stack">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>Local Agent Overview</h1>
          <p className="page-desc">
            Security ceilings, directory allowlists, encrypted Git tokens, operation history,
            and logs stay strictly on this machine. The CLI works standalone without this app.
          </p>
        </div>
        <div className="page-actions">
          <DaemonToolbarActions
            status={status}
            busy={daemonBusy}
            restartingWorker={restartingWorker}
            onTogglePause={onToggleDaemonPause}
            onReload={onReloadDaemon}
            onRestartWorker={onRestartWorker}
          />
          <button type="button" className="btn" disabled={refreshing} onClick={onRefresh}>
            <IconRefresh className="icon-sm" />
            {refreshing ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </header>

      <section className="hero-strip" aria-label="Agent identity and sandbox">
        <div className="hero-meta">
          <div className="hero-title-row">
            <h2>{status.agent_name || "Unnamed agent"}</h2>
            <span className={`badge ${status.paired ? "badge--ok" : "badge--warn"}`}>
              {status.paired ? <IconCheck className="icon-sm" /> : <IconWarning className="icon-sm" />}
              {status.paired ? "Paired" : "Not paired"}
            </span>
            <span className="badge">
              {status.os}/{status.arch}
            </span>
            <span className="badge">
              <IconShield className="icon-sm" />
              Local-only vault
            </span>
          </div>
          <div className="row">
            <span className="muted">
              Sandbox: <code className="inline-code">{status.sandbox_tier}</code>
            </span>
            <span className="muted">
              Run risk: <code className="inline-code">Tier {status.run_command_risk_tier}</code>
            </span>
            {status.agent_id ? (
              <span className="muted">
                ID: <code className="inline-code">{status.agent_id}</code>
              </span>
            ) : null}
          </div>
        </div>
        {status.agent_id ? (
          <div className="hero-actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => onCopy("agent ID", status.agent_id)}
            >
              {copiedKey === "agent ID" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
              Copy ID
            </button>
          </div>
        ) : null}
      </section>

      <div className="kpi-grid">
        <button type="button" className="kpi-card" onClick={() => onNavigateTab("activity", "operations")}>
          <span className="kpi-label">
            <IconActivity className="icon-sm" /> Operations
          </span>
          <span className="kpi-value">{status.operations_count ?? 0}</span>
          <span className="kpi-sub">
            View history <IconArrowRight className="icon-sm" />
          </span>
        </button>
        <button type="button" className="kpi-card" onClick={() => onNavigateTab("activity", "logs")}>
          <span className="kpi-label">
            <IconTerminal className="icon-sm" /> Log Lines
          </span>
          <span className="kpi-value">{status.logs_count ?? 0}</span>
          <span className="kpi-sub">
            Inspect logs <IconArrowRight className="icon-sm" />
          </span>
        </button>
        <button type="button" className="kpi-card" onClick={() => onNavigateTab("directories")}>
          <span className="kpi-label">
            <IconFolder className="icon-sm" /> Projects
          </span>
          <span className="kpi-value">{cfg.projects?.length ?? 0}</span>
          <span className="kpi-sub">
            {cfg.allowed_roots?.length ?? 0} root cap(s) <IconArrowRight className="icon-sm" />
          </span>
        </button>
        <button type="button" className="kpi-card" onClick={() => onNavigateTab("git")}>
          <span className="kpi-label">
            <IconKey className="icon-sm" /> Git Accounts
          </span>
          <span className="kpi-value">{status.git_accounts_count}</span>
          <span className="kpi-sub">
            AES-256-GCM <IconArrowRight className="icon-sm" />
          </span>
        </button>
      </div>

      <ConnectionAuthCard
        status={status}
        consoleURL={cfg.console_url}
        agentName={cfg.agent_name}
        pairing={pairing}
        busy={authBusy}
        copiedKey={copiedKey}
        onCopy={onCopy}
        onStartPair={onStartPair}
        onPairAuthKey={onPairAuthKey}
        onCancelPair={onCancelPair}
        onOpenBrowser={onOpenBrowser}
        onConnect={onConnectTunnel}
        onDisconnect={onDisconnectTunnel}
        onRotateToken={onRotateToken}
        onLogout={onLogout}
      />

      <DependencyHealthCard dependencies={status.dependencies} />

      <LocalIncidentsCard
        incidents={incidents}
        loading={incidentsLoading}
        error={incidentsError}
        canRestartWorker={Boolean(status.daemon && status.supervised)}
        restartingWorker={restartingWorker}
        onRefresh={onRefreshIncidents}
        onRestartWorker={onRestartWorker}
      />

      <form
        className="card"
        aria-labelledby="connection-heading"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          onSaveConfig(cfg, "Connection settings saved locally.");
        }}
      >
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="connection-heading">Agent Connection</h2>
            <p className="muted">Configure the local agent label and upstream graft-console URL.</p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="cfg-agent-name" className="field-label">
                Agent Name
              </label>
              <input
                id="cfg-agent-name"
                name="agent_name"
                type="text"
                value={cfg.agent_name}
                placeholder="workstation-dev"
                aria-describedby="hint-agent-name"
                onChange={(e) => onChangeCfg({ ...cfg, agent_name: e.target.value })}
              />
              <p id="hint-agent-name" className="field-hint">
                Leave blank to default to machine hostname. Agent ID (
                <code className="inline-code">{status.agent_id || "assigned on pair"}</code>) is immutable.
              </p>
            </div>
            <div className="field">
              <label htmlFor="cfg-console-url" className="field-label">
                Server URL (graft-console)
              </label>
              <input
                id="cfg-console-url"
                name="console_url"
                type="url"
                value={cfg.console_url}
                placeholder="https://graft.example.com"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                aria-invalid={cfgErrors.console_url ? "true" : undefined}
                aria-describedby={cfgErrors.console_url ? "err-console-url" : "hint-console-url"}
                onChange={(e) => {
                  onClearCfgError("console_url");
                  onChangeCfg({ ...cfg, console_url: e.target.value });
                }}
              />
              {cfgErrors.console_url ? (
                <p id="err-console-url" className="field-error">
                  {cfgErrors.console_url}
                </p>
              ) : (
                <p id="hint-console-url" className="field-hint">
                  Outbound HTTPS endpoint for pairing and MCP routing.
                </p>
              )}
            </div>
          </div>
        </div>
        <div className="card-footer">
          <span className="muted">
            Mode ceiling: <code className="inline-code">{cfg.max_mode}</code>
          </span>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save Connection"}
          </button>
        </div>
      </form>

      <NodeLabelsEditor
        nodeLabels={cfg.node_labels ?? {}}
        status={status}
        saving={saving}
        onChange={(nextLabels) => onChangeCfg({ ...cfg, node_labels: nextLabels })}
        onSave={() => onSaveConfig(cfg, "Node roles and labels saved locally.")}
      />

      <section className="card" aria-labelledby="rtc-privacy-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="rtc-privacy-heading">WebRTC Remote Task Viewing</h2>
            <p className="muted">
              Controls direct P2P WebRTC DataChannel (<code className="inline-code">graft-tasks-v1</code>) access from your paired Console or Browser Workbench. Zero task records are stored on graft-console.
            </p>
          </div>
          <span
            className={`badge ${
              (status.active_rtc_viewers ?? 0) > 0
                ? "badge--warn"
                : cfg.allow_remote_view !== false
                  ? "badge--ok"
                  : ""
            }`}
          >
            {(status.active_rtc_viewers ?? 0) > 0
              ? `${status.active_rtc_viewers} active viewer(s)`
              : cfg.allow_remote_view !== false
                ? "Enabled"
                : "Disabled locally"}
          </span>
        </div>
        <div className="card-body">
          <label className="radio-card" htmlFor="cfg-allow-remote-view">
            <input
              id="cfg-allow-remote-view"
              type="checkbox"
              checked={cfg.allow_remote_view !== false}
              disabled={saving || rtcBusy}
              onChange={(e) => {
                const enabled = e.target.checked;
                const next = { ...cfg, allow_remote_view: enabled };
                onChangeCfg(next);
                onSaveConfig(
                  next,
                  enabled
                    ? "WebRTC remote task viewing enabled locally."
                    : "WebRTC remote task viewing disabled locally; active viewers disconnected.",
                );
              }}
            />
            <span className="radio-card-copy">
              <span className="radio-card-title">Allow direct P2P WebRTC remote task viewing</span>
              <span className="radio-card-desc">
                When turned off, graft-agent advertises <code className="inline-code">webrtc_view_disabled</code>, closes any open P2P DataChannels immediately, and blocks new remote inspection requests with a non-blocking status toast on the viewer.
              </span>
            </span>
          </label>
        </div>
        <div className="card-footer">
          <span className="muted">
            CLI: <code className="inline-code">graft-agent rtc reject</code> or{" "}
            <code className="inline-code">graft-agent config set --allow-remote-view=false</code>
          </span>
          {onRejectRTCViewers ? (
            <button
              type="button"
              className={`btn btn-sm ${(status.active_rtc_viewers ?? 0) > 0 ? "btn-danger-solid" : "btn-danger-ghost"}`}
              disabled={rtcBusy || saving}
              onClick={onRejectRTCViewers}
            >
              {rtcBusy ? "Disconnecting..." : "Disconnect Viewers"}
            </button>
          ) : null}
        </div>
      </section>

      <section className="card" aria-labelledby="paths-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="paths-heading">Local Storage Paths</h2>
            <p className="muted">Files written with 0600 permissions; never uploaded to the control plane.</p>
          </div>
        </div>
        <div className="path-list">
          <div className="path-row">
            <div className="path-meta">
              <span className="kv-label">Config file (agent.json)</span>
              <code className="path-code">{status.config_path}</code>
            </div>
            <button
              type="button"
              className="btn btn-sm"
              aria-label="Copy config path"
              onClick={() => onCopy("config path", status.config_path)}
            >
              {copiedKey === "config path" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
              Copy
            </button>
          </div>
          {status.logs_dir ? (
            <div className="path-row">
              <div className="path-meta">
                <span className="kv-label">Logs directory (agent.db, operations.jsonl, agent.log)</span>
                <code className="path-code">{status.logs_dir}</code>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                aria-label="Copy logs directory path"
                onClick={() => onCopy("logs path", status.logs_dir!)}
              >
                {copiedKey === "logs path" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
                Copy
              </button>
            </div>
          ) : null}
        </div>
      </section>

      <section className="card" aria-labelledby="appearance-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="appearance-heading">Appearance &amp; Color Themes</h2>
            <p className="muted">
              Each palette includes a dedicated light daylight surface pair and a matching dark mode.
            </p>
          </div>
          <div className="theme-switch" role="group" aria-label="Appearance mode">
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "system"}
              aria-label={`Follow system mode (currently ${systemDark ? "dark" : "light"})`}
              onClick={() => onChangeTheme("system")}
            >
              <IconMonitor className="icon-sm" />
              <span>Auto</span>
            </button>
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "light"}
              aria-label="Light mode"
              onClick={() => onChangeTheme("light")}
            >
              <IconSun className="icon-sm" />
              <span>Light</span>
            </button>
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "dark"}
              aria-label="Dark mode"
              onClick={() => onChangeTheme("dark")}
            >
              <IconMoon className="icon-sm" />
              <span>Dark</span>
            </button>
          </div>
        </div>
        <div className="card-body">
          <div className="palette-grid" role="group" aria-label="Color palettes">
            {PALETTE_OPTIONS.map((opt) => {
              const active = palette === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  className="palette-card"
                  data-preview-palette={opt.id}
                  aria-pressed={active}
                  onClick={() => onChangePalette(opt.id)}
                >
                  <span className="palette-preview" aria-hidden="true">
                    <span className="palette-preview-light">
                      <span className="palette-preview-sidebar">
                        <span className="palette-preview-bar" />
                        <span className="palette-preview-bar palette-preview-bar--muted" />
                        <span className="palette-preview-bar palette-preview-bar--muted" />
                      </span>
                      <span className="palette-preview-body">
                        <span className="palette-preview-surface">
                          <span className="palette-preview-pill" />
                        </span>
                      </span>
                    </span>
                    <span className="palette-preview-dark">
                      <span className="palette-preview-dark-card" />
                      <span className="palette-preview-dark-dot" />
                    </span>
                  </span>
                  <span className="palette-card-meta">
                    <span className="palette-card-name">{opt.name}</span>
                    {active ? <IconCheck className="icon-sm" /> : null}
                  </span>
                  <span className="palette-card-desc">{opt.desc}</span>
                </button>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
