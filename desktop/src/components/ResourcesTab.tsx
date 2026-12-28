import type React from "react";
import type { AgentConfig } from "../env";
import { DEFAULT_AUTO_UPDATE, DEFAULT_SANDBOX_RESOURCES } from "../types";

const MODE_OPTIONS: Array<{
  value: AgentConfig["max_mode"];
  title: string;
  desc: string;
}> = [
  { value: "read", title: "Read only", desc: "Browse and search files without edits or commands." },
  { value: "write", title: "Read & Write", desc: "Allow scoped file edits inside mounted workspaces." },
  { value: "exec", title: "Read, Write & Exec", desc: "Allow sandboxed commands up to local limits." },
];

export interface ResourcesTabProps {
  cfg: AgentConfig;
  logging: NonNullable<AgentConfig["logging"]>;
  cfgErrors: Record<string, string>;
  isDirty: boolean;
  saving: boolean;
  onChangeCfg: (next: AgentConfig) => void;
  onClearError: (key: string) => void;
  onDiscard: () => void;
  onSave: (next: AgentConfig, message: string) => void;
}

export function ResourcesTab({
  cfg,
  logging,
  cfgErrors,
  isDirty,
  saving,
  onChangeCfg,
  onClearError,
  onDiscard,
  onSave,
}: ResourcesTabProps): React.JSX.Element {
  return (
    <form
      className="view-enter skeleton-stack"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        onSave(cfg, "Resource and logging settings saved locally.");
      }}
    >
      <header className="page-header">
        <div className="page-header-copy">
          <h1>Resources &amp; Logging</h1>
          <p className="page-desc">
            Local resource guardrails applied by graft-agent; Linux memory limits require systemd-run/user bus (advisory otherwise), and disk limits are checked post-command. graft-console cannot escalate beyond these ceilings.
          </p>
        </div>
        <div className="page-actions">
          {isDirty ? (
            <button type="button" className="btn" onClick={onDiscard} disabled={saving}>
              Discard
            </button>
          ) : null}
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save Settings"}
          </button>
        </div>
      </header>

      <section className="card" aria-labelledby="res-ceiling-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-ceiling-heading">Permission Ceiling</h2>
            <p className="muted">Maximum capability allowed for any remote session on this device.</p>
          </div>
        </div>
        <div className="card-body">
          <fieldset className="fieldset">
            <legend className="visually-hidden">Local permission ceiling</legend>
            <div className="radio-grid">
              {MODE_OPTIONS.map((opt) => (
                <label className="radio-card" key={opt.value} htmlFor={`mode-${opt.value}`}>
                  <input
                    id={`mode-${opt.value}`}
                    type="radio"
                    name="max_mode"
                    value={opt.value}
                    checked={cfg.max_mode === opt.value}
                    onChange={() => onChangeCfg({ ...cfg, max_mode: opt.value })}
                  />
                  <span className="radio-card-copy">
                    <span className="radio-card-title">{opt.title}</span>
                    <span className="radio-card-desc">{opt.desc}</span>
                  </span>
                </label>
              ))}
            </div>
          </fieldset>
        </div>
      </section>

      <section className="card" aria-labelledby="res-limits-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-limits-heading">Execution &amp; Sandbox Quotas</h2>
            <p className="muted">Bound memory, temporary storage, disk, concurrency, and command timeout.</p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="res-mem" className="field-label">Max Memory per Command</label>
              <div className="input-unit-wrap">
                <input
                  id="res-mem"
                  type="number"
                  min={128}
                  max={1048576}
                  value={cfg.resources.max_memory_mb}
                  aria-invalid={cfgErrors.max_memory_mb ? "true" : undefined}
                  aria-describedby={cfgErrors.max_memory_mb ? "err-mem" : "hint-mem"}
                  onChange={(e) => {
                    onClearError("max_memory_mb");
                    onChangeCfg({ ...cfg, resources: { ...cfg.resources, max_memory_mb: Number(e.target.value) } });
                  }}
                />
                <span className="input-unit" aria-hidden="true">MB</span>
              </div>
              {cfgErrors.max_memory_mb ? (
                <p id="err-mem" className="field-error">{cfgErrors.max_memory_mb}</p>
              ) : (
                <p id="hint-mem" className="field-hint">Range: 128–1,048,576 MB (default 2,048). Enforced on Linux via systemd-run cgroup when available; advisory on macOS/Windows.</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-tmpfs" className="field-label">Sandbox tmpfs Size</label>
              <div className="input-unit-wrap">
                <input
                  id="res-tmpfs"
                  type="number"
                  min={0}
                  max={65536}
                  value={cfg.resources.tmpfs_mb}
                  aria-invalid={cfgErrors.tmpfs_mb ? "true" : undefined}
                  aria-describedby={cfgErrors.tmpfs_mb ? "err-tmpfs" : "hint-tmpfs"}
                  onChange={(e) => {
                    onClearError("tmpfs_mb");
                    onChangeCfg({ ...cfg, resources: { ...cfg.resources, tmpfs_mb: Number(e.target.value) } });
                  }}
                />
                <span className="input-unit" aria-hidden="true">MB</span>
              </div>
              {cfgErrors.tmpfs_mb ? (
                <p id="err-tmpfs" className="field-error">{cfgErrors.tmpfs_mb}</p>
              ) : (
                <p id="hint-tmpfs" className="field-hint">Set 0 for auto sizing (default 10,240 MB; max 65,536 MB).</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-disk" className="field-label">Workspace Disk Quota</label>
              <div className="input-unit-wrap">
                <input
                  id="res-disk"
                  type="number"
                  min={1}
                  max={4096}
                  value={cfg.resources.max_disk_gb}
                  aria-invalid={cfgErrors.max_disk_gb ? "true" : undefined}
                  aria-describedby={cfgErrors.max_disk_gb ? "err-disk" : "hint-disk"}
                  onChange={(e) => {
                    onClearError("max_disk_gb");
                    onChangeCfg({ ...cfg, resources: { ...cfg.resources, max_disk_gb: Number(e.target.value) } });
                  }}
                />
                <span className="input-unit" aria-hidden="true">GB</span>
              </div>
              {cfgErrors.max_disk_gb ? (
                <p id="err-disk" className="field-error">{cfgErrors.max_disk_gb}</p>
              ) : (
                <p id="hint-disk" className="field-hint">Range: 1–4,096 GB (default 20).</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-conc" className="field-label">Max Concurrent Commands</label>
              <input
                id="res-conc"
                type="number"
                min={1}
                max={32}
                value={cfg.max_exec_concurrency}
                aria-invalid={cfgErrors.max_exec_concurrency ? "true" : undefined}
                aria-describedby={cfgErrors.max_exec_concurrency ? "err-conc" : "hint-conc"}
                onChange={(e) => {
                  onClearError("max_exec_concurrency");
                  onChangeCfg({ ...cfg, max_exec_concurrency: Number(e.target.value) });
                }}
              />
              {cfgErrors.max_exec_concurrency ? (
                <p id="err-conc" className="field-error">{cfgErrors.max_exec_concurrency}</p>
              ) : (
                <p id="hint-conc" className="field-hint">Range: 1–32 parallel slots (default 2).</p>
              )}
            </div>

            <div className="field grid-span-2">
              <label htmlFor="res-timeout" className="field-label">Command Timeout</label>
              <div className="input-unit-wrap">
                <input
                  id="res-timeout"
                  type="number"
                  min={5}
                  max={3600}
                  value={cfg.resources.command_timeout_seconds}
                  aria-invalid={cfgErrors.command_timeout_seconds ? "true" : undefined}
                  aria-describedby={cfgErrors.command_timeout_seconds ? "err-timeout" : "hint-timeout"}
                  onChange={(e) => {
                    onClearError("command_timeout_seconds");
                    onChangeCfg({
                      ...cfg,
                      resources: { ...cfg.resources, command_timeout_seconds: Number(e.target.value) },
                    });
                  }}
                />
                <span className="input-unit" aria-hidden="true">sec</span>
              </div>
              {cfgErrors.command_timeout_seconds ? (
                <p id="err-timeout" className="field-error">{cfgErrors.command_timeout_seconds}</p>
              ) : (
                <p id="hint-timeout" className="field-hint">Range: 5–3,600 seconds (default 120).</p>
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="card" aria-labelledby="res-sandbox-gc-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-sandbox-gc-heading">Workspace Quotas &amp; Auto-GC</h2>
            <p className="muted">
              Control maximum active workspaces/workdirs, idle/absolute TTLs, scheduled garbage collection, and post-merge cleanup.
            </p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="res-max-ws" className="field-label">Max Active Workspaces</label>
              <input
                id="res-max-ws"
                type="number"
                min={1}
                max={512}
                value={cfg.resources.max_workspaces ?? DEFAULT_SANDBOX_RESOURCES.max_workspaces}
                aria-invalid={cfgErrors.max_workspaces ? "true" : undefined}
                aria-describedby={cfgErrors.max_workspaces ? "err-max-ws" : "hint-max-ws"}
                onChange={(e) => {
                  onClearError("max_workspaces");
                  onChangeCfg({
                    ...cfg,
                    resources: { ...cfg.resources, max_workspaces: Number(e.target.value) },
                  });
                }}
              />
              {cfgErrors.max_workspaces ? (
                <p id="err-max-ws" className="field-error">{cfgErrors.max_workspaces}</p>
              ) : (
                <p id="hint-max-ws" className="field-hint">Range: 1–512 (default 128). Applies to baselines + session workspaces.</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-max-wd" className="field-label">Max Multi-Repo Workdirs</label>
              <input
                id="res-max-wd"
                type="number"
                min={1}
                max={512}
                value={cfg.resources.max_workdirs ?? DEFAULT_SANDBOX_RESOURCES.max_workdirs}
                aria-invalid={cfgErrors.max_workdirs ? "true" : undefined}
                aria-describedby={cfgErrors.max_workdirs ? "err-max-wd" : "hint-max-wd"}
                onChange={(e) => {
                  onClearError("max_workdirs");
                  onChangeCfg({
                    ...cfg,
                    resources: { ...cfg.resources, max_workdirs: Number(e.target.value) },
                  });
                }}
              />
              {cfgErrors.max_workdirs ? (
                <p id="err-max-wd" className="field-error">{cfgErrors.max_workdirs}</p>
              ) : (
                <p id="hint-max-wd" className="field-hint">Range: 1–512 (default 128). Applies to RFC-0026 sandbox workdirs.</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-ws-ttl" className="field-label">Workspace TTL</label>
              <div className="input-unit-wrap">
                <input
                  id="res-ws-ttl"
                  type="number"
                  min={1}
                  max={720}
                  value={cfg.resources.workspace_ttl_hours ?? DEFAULT_SANDBOX_RESOURCES.workspace_ttl_hours}
                  aria-invalid={cfgErrors.workspace_ttl_hours ? "true" : undefined}
                  aria-describedby={cfgErrors.workspace_ttl_hours ? "err-ws-ttl" : "hint-ws-ttl"}
                  onChange={(e) => {
                    onClearError("workspace_ttl_hours");
                    onChangeCfg({
                      ...cfg,
                      resources: { ...cfg.resources, workspace_ttl_hours: Number(e.target.value) },
                    });
                  }}
                />
                <span className="input-unit" aria-hidden="true">hr</span>
              </div>
              {cfgErrors.workspace_ttl_hours ? (
                <p id="err-ws-ttl" className="field-error">{cfgErrors.workspace_ttl_hours}</p>
              ) : (
                <p id="hint-ws-ttl" className="field-hint">Range: 1–720 hours (default 24). Dirty workspaces are archived to trash before removal.</p>
              )}
            </div>

            <div className="field">
              <label htmlFor="res-ws-idle-ttl" className="field-label">Clean Idle TTL</label>
              <div className="input-unit-wrap">
                <input
                  id="res-ws-idle-ttl"
                  type="number"
                  min={1}
                  max={720}
                  value={cfg.resources.workspace_idle_ttl_hours ?? DEFAULT_SANDBOX_RESOURCES.workspace_idle_ttl_hours}
                  aria-invalid={cfgErrors.workspace_idle_ttl_hours ? "true" : undefined}
                  aria-describedby={cfgErrors.workspace_idle_ttl_hours ? "err-ws-idle-ttl" : "hint-ws-idle-ttl"}
                  onChange={(e) => {
                    onClearError("workspace_idle_ttl_hours");
                    onChangeCfg({
                      ...cfg,
                      resources: { ...cfg.resources, workspace_idle_ttl_hours: Number(e.target.value) },
                    });
                  }}
                />
                <span className="input-unit" aria-hidden="true">hr</span>
              </div>
              {cfgErrors.workspace_idle_ttl_hours ? (
                <p id="err-ws-idle-ttl" className="field-error">{cfgErrors.workspace_idle_ttl_hours}</p>
              ) : (
                <p id="hint-ws-idle-ttl" className="field-hint">Range: 1–720 hours (default 12). Evicts clean unpinned idle workspaces early.</p>
              )}
            </div>

            <div className="field grid-span-2">
              <label htmlFor="res-gc-interval" className="field-label">Auto-GC Sweep Interval</label>
              <div className="input-unit-wrap">
                <input
                  id="res-gc-interval"
                  type="number"
                  min={1}
                  max={1440}
                  value={cfg.resources.auto_gc_interval_minutes ?? DEFAULT_SANDBOX_RESOURCES.auto_gc_interval_minutes}
                  aria-invalid={cfgErrors.auto_gc_interval_minutes ? "true" : undefined}
                  aria-describedby={cfgErrors.auto_gc_interval_minutes ? "err-gc-interval" : "hint-gc-interval"}
                  onChange={(e) => {
                    onClearError("auto_gc_interval_minutes");
                    onChangeCfg({
                      ...cfg,
                      resources: { ...cfg.resources, auto_gc_interval_minutes: Number(e.target.value) },
                    });
                  }}
                />
                <span className="input-unit" aria-hidden="true">min</span>
              </div>
              {cfgErrors.auto_gc_interval_minutes ? (
                <p id="err-gc-interval" className="field-error">{cfgErrors.auto_gc_interval_minutes}</p>
              ) : (
                <p id="hint-gc-interval" className="field-hint">Range: 1–1,440 minutes (default 10). Hot-reloaded without daemon restart.</p>
              )}
            </div>

            <div className="field grid-span-2">
              <label className="radio-card" htmlFor="res-auto-cleanup-merged">
                <input
                  id="res-auto-cleanup-merged"
                  type="checkbox"
                  checked={cfg.resources.auto_cleanup_merged_pr ?? DEFAULT_SANDBOX_RESOURCES.auto_cleanup_merged_pr}
                  onChange={(e) =>
                    onChangeCfg({
                      ...cfg,
                      resources: { ...cfg.resources, auto_cleanup_merged_pr: e.target.checked },
                    })
                  }
                />
                <span className="radio-card-copy">
                  <span className="radio-card-title">Auto-clean workspaces after PR/branch merge</span>
                  <span className="radio-card-desc">
                    Automatically remove clean, unpinned workspaces and worktrees immediately after PR merge or once Auto-GC detects the branch is merged.
                  </span>
                </span>
              </label>
            </div>
          </div>
        </div>
      </section>

      <section className="card" aria-labelledby="res-update-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-update-heading">Automatic Updates</h2>
            <p className="muted">
              Enabled by default on daemon/service release builds with Ed25519 signature verification, idle drain, and automatic rollback.
            </p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="upd-mode" className="field-label">Update Mode</label>
              <select
                id="upd-mode"
                value={cfg.auto_update?.mode ?? DEFAULT_AUTO_UPDATE.mode}
                onChange={(e) =>
                  onChangeCfg({
                    ...cfg,
                    auto_update: {
                      ...DEFAULT_AUTO_UPDATE,
                      ...(cfg.auto_update ?? {}),
                      mode: e.target.value as NonNullable<AgentConfig["auto_update"]>["mode"],
                    },
                  })
                }
              >
                <option value="apply">Auto-apply (default)</option>
                <option value="notify">Notify only</option>
                <option value="off">Off</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="upd-track" className="field-label">Release Track</label>
              <select
                id="upd-track"
                value={cfg.auto_update?.track ?? DEFAULT_AUTO_UPDATE.track}
                onChange={(e) =>
                  onChangeCfg({
                    ...cfg,
                    auto_update: {
                      ...DEFAULT_AUTO_UPDATE,
                      ...(cfg.auto_update ?? {}),
                      track: e.target.value as NonNullable<AgentConfig["auto_update"]>["track"],
                    },
                  })
                }
              >
                <option value="stable">stable</option>
                <option value="canary">canary</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="upd-interval" className="field-label">Check Interval</label>
              <div className="input-unit-wrap">
                <input
                  id="upd-interval"
                  type="number"
                  min={1}
                  max={168}
                  value={cfg.auto_update?.check_interval_hours ?? DEFAULT_AUTO_UPDATE.check_interval_hours}
                  aria-invalid={cfgErrors.update_interval_hours ? "true" : undefined}
                  aria-describedby={cfgErrors.update_interval_hours ? "err-upd-interval" : "hint-upd-interval"}
                  onChange={(e) => {
                    onClearError("update_interval_hours");
                    onChangeCfg({
                      ...cfg,
                      auto_update: {
                        ...DEFAULT_AUTO_UPDATE,
                        ...(cfg.auto_update ?? {}),
                        check_interval_hours: Number(e.target.value),
                      },
                    });
                  }}
                />
                <span className="input-unit" aria-hidden="true">hr</span>
              </div>
              {cfgErrors.update_interval_hours ? (
                <p id="err-upd-interval" className="field-error">{cfgErrors.update_interval_hours}</p>
              ) : (
                <p id="hint-upd-interval" className="field-hint">Range: 1–168 hours (default 6, with jitter).</p>
              )}
            </div>
            <div className="field">
              <label htmlFor="upd-window" className="field-label">Maintenance Window (optional)</label>
              <input
                id="upd-window"
                type="text"
                placeholder="e.g. 02:00-05:00"
                value={cfg.auto_update?.maintenance_window ?? DEFAULT_AUTO_UPDATE.maintenance_window}
                aria-invalid={cfgErrors.maintenance_window ? "true" : undefined}
                aria-describedby={cfgErrors.maintenance_window ? "err-upd-window" : "hint-upd-window"}
                onChange={(e) => {
                  onClearError("maintenance_window");
                  onChangeCfg({
                    ...cfg,
                    auto_update: {
                      ...DEFAULT_AUTO_UPDATE,
                      ...(cfg.auto_update ?? {}),
                      maintenance_window: e.target.value,
                    },
                  });
                }}
              />
              {cfgErrors.maintenance_window ? (
                <p id="err-upd-window" className="field-error">{cfgErrors.maintenance_window}</p>
              ) : (
                <p id="hint-upd-window" className="field-hint">Local HH:MM-HH:MM. Leave blank to update whenever idle.</p>
              )}
            </div>
          </div>
        </div>
      </section>

      <section className="card" aria-labelledby="res-autostart-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-autostart-heading">Startup on Login</h2>
            <p className="muted">
              Disabled by default. When enabled, graft-agent registers an OS user-level background service so it starts automatically on sign-in.
            </p>
          </div>
        </div>
        <div className="card-body">
          <label className="radio-card" htmlFor="cfg-auto-start">
            <input
              id="cfg-auto-start"
              type="checkbox"
              checked={Boolean(cfg.auto_start)}
              onChange={(e) => onChangeCfg({ ...cfg, auto_start: e.target.checked })}
            />
            <span className="radio-card-copy">
              <span className="radio-card-title">Start graft-agent automatically on login</span>
              <span className="radio-card-desc">
                Uses LaunchAgents on macOS (takes effect on next login), systemd --user on Linux (run loginctl enable-linger for headless servers), and Task Scheduler on Windows. Disabling removes auto-start without stopping the current session.
              </span>
            </span>
          </label>
        </div>
      </section>

      <section className="card" aria-labelledby="res-log-heading">
        <div className="card-header">
          <div className="card-header-copy">
            <h2 id="res-log-heading">Local Logging &amp; Retention</h2>
            <p className="muted">Controls rotation and redaction detail for agent.db (SQLite audit store) and agent.log.</p>
          </div>
        </div>
        <div className="card-body">
          <div className="grid-2">
            <div className="field">
              <label htmlFor="log-cfg-level" className="field-label">Log Level</label>
              <select
                id="log-cfg-level"
                value={logging.level}
                onChange={(e) =>
                  onChangeCfg({
                    ...cfg,
                    logging: { ...logging, level: e.target.value as NonNullable<AgentConfig["logging"]>["level"] },
                  })
                }
              >
                <option value="debug">debug</option>
                <option value="info">info</option>
                <option value="warn">warn</option>
                <option value="error">error</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="log-cfg-payload" className="field-label">Operation Payload Mode</label>
              <select
                id="log-cfg-payload"
                value={logging.payload_mode}
                onChange={(e) =>
                  onChangeCfg({
                    ...cfg,
                    logging: {
                      ...logging,
                      payload_mode: e.target.value as NonNullable<AgentConfig["logging"]>["payload_mode"],
                    },
                  })
                }
              >
                <option value="metadata">metadata (no args/result body)</option>
                <option value="preview">preview (redacted 2 KiB)</option>
                <option value="full">full (redacted 16 KiB)</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="log-cfg-retention" className="field-label">Retention Period</label>
              <div className="input-unit-wrap">
                <input
                  id="log-cfg-retention"
                  type="number"
                  min={1}
                  max={3}
                  value={logging.retention_days}
                  aria-invalid={cfgErrors.retention_days ? "true" : undefined}
                  aria-describedby={cfgErrors.retention_days ? "err-retention" : "hint-retention"}
                  onChange={(e) => {
                    onClearError("retention_days");
                    onChangeCfg({ ...cfg, logging: { ...logging, retention_days: Number(e.target.value) } });
                  }}
                />
                <span className="input-unit" aria-hidden="true">days</span>
              </div>
              {cfgErrors.retention_days ? (
                <p id="err-retention" className="field-error">{cfgErrors.retention_days}</p>
              ) : (
                <p id="hint-retention" className="field-hint">Range: 1–3 days.</p>
              )}
            </div>
            <div className="field">
              <label htmlFor="log-cfg-maxfile" className="field-label">Max Single Log File</label>
              <div className="input-unit-wrap">
                <input
                  id="log-cfg-maxfile"
                  type="number"
                  min={1}
                  max={100}
                  value={logging.max_file_mb}
                  aria-invalid={cfgErrors.max_file_mb ? "true" : undefined}
                  aria-describedby={cfgErrors.max_file_mb ? "err-maxfile" : "hint-maxfile"}
                  onChange={(e) => {
                    onClearError("max_file_mb");
                    onChangeCfg({ ...cfg, logging: { ...logging, max_file_mb: Number(e.target.value) } });
                  }}
                />
                <span className="input-unit" aria-hidden="true">MB</span>
              </div>
              {cfgErrors.max_file_mb ? (
                <p id="err-maxfile" className="field-error">{cfgErrors.max_file_mb}</p>
              ) : (
                <p id="hint-maxfile" className="field-hint">Range: 1–100 MB per rotated file.</p>
              )}
            </div>
          </div>
        </div>
        <div className="card-footer">
          <span className="muted">Changes apply on save via local loopback API.</span>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            {saving ? "Saving..." : "Save Resource & Logging Settings"}
          </button>
        </div>
      </section>
    </form>
  );
}
