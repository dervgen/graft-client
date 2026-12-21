import { useCallback, useEffect, useState } from "react";
import type React from "react";

type Tab = "overview" | "activity" | "resources" | "directories" | "git";
type ActivityView = "operations" | "logs";

interface AgentStatus {
  version: string;
  os: string;
  arch: string;
  agent_id: string;
  agent_name: string;
  console_url: string;
  paired: boolean;
  sandbox_tier: string;
  run_command_risk_tier: string;
  config_path: string;
  logs_dir?: string;
  operations_count?: number;
  logs_count?: number;
  git_accounts_count: number;
}

interface ResourceConfig {
  max_memory_mb: number;
  tmpfs_mb: number;
  max_disk_gb: number;
  command_timeout_seconds: number;
}

interface LoggingConfig {
  retention_days?: number;
  max_file_mb?: number;
  payload_mode?: "metadata" | "preview" | "full";
  level?: "debug" | "info" | "warn" | "error";
}

interface ProjectConfig {
  alias: string;
  path: string;
  default_mode: "read" | "write" | "exec";
  checkout_strategy?: "clone" | "direct";
}

interface AgentConfig {
  console_url: string;
  agent_id?: string;
  agent_name: string;
  data_dir?: string;
  max_mode: "read" | "write" | "exec";
  allow_unsandboxed_exec?: boolean;
  max_exec_concurrency: number;
  resources: ResourceConfig;
  logging?: LoggingConfig;
  allowed_roots?: string[];
  projects?: ProjectConfig[];
}

interface GitAccountSummary {
  id: string;
  provider: "github" | "gitlab";
  host: string;
  label: string;
  masked_hint: string;
  username?: string;
  repo_allowlist?: string[];
  status: string;
  last_error?: string;
}

interface OperationRecord {
  id: string;
  timestamp: string;
  event: string;
  call_id?: string;
  session_id?: string;
  agent_id?: string;
  workspace_id?: string;
  repo?: string;
  tool?: string;
  action?: string;
  risk_tier?: string;
  sandbox_tier?: string;
  status: string;
  is_error?: boolean;
  error_code?: string;
  exit_code?: number;
  duration_ms?: number;
  argv_preview?: string;
  args_preview?: string;
  result_preview?: string;
  accessed_paths?: string[];
}

interface LogEntry {
  time: string;
  level: string;
  msg: string;
  attrs?: Record<string, unknown>;
}

function formatTS(raw: string): string {
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function App(): React.JSX.Element {
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [cfg, setCfg] = useState<AgentConfig | null>(null);
  const [accounts, setAccounts] = useState<GitAccountSummary[]>([]);
  const [notice, setNotice] = useState<string>("");
  const [error, setError] = useState<string>("");

  const [activityView, setActivityView] = useState<ActivityView>("operations");
  const [operations, setOperations] = useState<OperationRecord[]>([]);
  const [opsTotal, setOpsTotal] = useState(0);
  const [opsPath, setOpsPath] = useState("");
  const [opsQuery, setOpsQuery] = useState("");
  const [opsStatus, setOpsStatus] = useState("");
  const [expandedOpId, setExpandedOpId] = useState<string | null>(null);
  const [confirmClearOps, setConfirmClearOps] = useState(false);

  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [logsPath, setLogsPath] = useState("");
  const [logLevel, setLogLevel] = useState("");
  const [logQuery, setLogQuery] = useState("");
  const [confirmClearLogs, setConfirmClearLogs] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [newProvider, setNewProvider] = useState<"github" | "gitlab">("github");
  const [newHost, setNewHost] = useState("https://github.com");
  const [newLabel, setNewLabel] = useState("");
  const [newToken, setNewToken] = useState("");
  const [newAllowlist, setNewAllowlist] = useState("");

  const loadAll = useCallback(async () => {
    setError("");
    try {
      const [st, c, git] = await Promise.all([
        window.graftDesktop.getStatus() as Promise<AgentStatus>,
        window.graftDesktop.getConfig(),
        window.graftDesktop.listGitAccounts(),
      ]);
      setStatus(st);
      setCfg(c);
      setAccounts(git.accounts ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const loadActivity = useCallback(async () => {
    try {
      const [opsRes, logsRes] = await Promise.all([
        window.graftDesktop.listOperations({
          limit: 100,
          ...(opsStatus ? { status: opsStatus } : {}),
          ...(opsQuery.trim() ? { q: opsQuery.trim() } : {}),
        }),
        window.graftDesktop.listLogs({
          limit: 200,
          ...(logLevel ? { level: logLevel } : {}),
          ...(logQuery.trim() ? { q: logQuery.trim() } : {}),
        }),
      ]);
      setOperations(opsRes.operations ?? []);
      setOpsTotal(opsRes.total ?? 0);
      setOpsPath(opsRes.path ?? "");
      setLogs(logsRes.logs ?? []);
      setLogsTotal(logsRes.total ?? 0);
      setLogsPath(logsRes.path ?? "");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [logLevel, logQuery, opsQuery, opsStatus]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (tab !== "activity") return;
    void loadActivity();
    if (!autoRefresh) return;
    const timer = setInterval(() => {
      void loadActivity();
    }, 3000);
    return () => clearInterval(timer);
  }, [autoRefresh, loadActivity, tab]);

  const saveConfig = async (next: AgentConfig) => {
    setNotice("");
    setError("");
    try {
      const saved = await window.graftDesktop.saveConfig(next);
      setCfg(saved);
      setNotice("Settings saved locally.");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const addAllowedRoot = async () => {
    if (!cfg) return;
    const picked = await window.graftDesktop.pickDirectory();
    if (!picked) return;
    const roots = Array.from(new Set([...(cfg.allowed_roots ?? []), picked]));
    setCfg({ ...cfg, allowed_roots: roots });
  };

  const addProject = async () => {
    if (!cfg) return;
    const picked = await window.graftDesktop.pickDirectory();
    if (!picked) return;
    setError("");
    try {
      const check = await window.graftDesktop.checkProject(picked);
      const next: ProjectConfig = {
        alias: check.alias,
        path: check.path,
        default_mode: "read",
        checkout_strategy: "clone",
      };
      setCfg({ ...cfg, projects: [...(cfg.projects ?? []), next] });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const addGitAccount = async () => {
    setError("");
    setNotice("");
    try {
      const allowlist = newAllowlist
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await window.graftDesktop.addGitAccount({
        provider: newProvider,
        host: newHost.trim(),
        label: newLabel.trim(),
        token: newToken.trim(),
        repo_allowlist: allowlist,
      });
      setNewToken("");
      setNewLabel("");
      setNewAllowlist("");
      setNotice("Credential encrypted locally in git-hosts.enc (never uploaded to server).");
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const clearOperations = async () => {
    await window.graftDesktop.clearOperations();
    setConfirmClearOps(false);
    setExpandedOpId(null);
    await Promise.all([loadActivity(), loadAll()]);
  };

  const clearLogs = async () => {
    await window.graftDesktop.clearLogs();
    setConfirmClearLogs(false);
    await Promise.all([loadActivity(), loadAll()]);
  };

  const logging: LoggingConfig = cfg?.logging ?? {
    retention_days: 30,
    max_file_mb: 10,
    payload_mode: "preview",
    level: "info",
  };

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">graft-agent</div>
        <div className="sidebar-note">CLI + optional Electron</div>
        <button className={`nav-btn ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
          Overview
        </button>
        <button className={`nav-btn ${tab === "activity" ? "active" : ""}`} onClick={() => setTab("activity")}>
          Activity &amp; Logs
        </button>
        <button className={`nav-btn ${tab === "resources" ? "active" : ""}`} onClick={() => setTab("resources")}>
          Resources &amp; Logging
        </button>
        <button className={`nav-btn ${tab === "directories" ? "active" : ""}`} onClick={() => setTab("directories")}>
          Directory Access
        </button>
        <button className={`nav-btn ${tab === "git" ? "active" : ""}`} onClick={() => setTab("git")}>
          GitHub / GitLab
        </button>
      </aside>

      <main className="main">
        {error ? <div className="banner" role="alert">{error}</div> : null}
        {notice ? <div className="card">{notice}</div> : null}

        {tab === "overview" && status && cfg ? (
          <div className="card">
            <h1>Local Agent Status</h1>
            <p className="muted">
              All core security data (memory limits, directory allowlists, GitHub/GitLab PATs, operation records, logs, and code) stays strictly on this machine.
              The CLI runs standalone without this Electron app.
            </p>
            <div className="grid-2">
              <div>
                <div className="muted">Agent</div>
                <div>{status.agent_name} <span className="badge">{status.os}/{status.arch}</span></div>
              </div>
              <div>
                <div className="muted">Sandbox Tier</div>
                <div><span className="badge">{status.sandbox_tier}</span> (Risk {status.run_command_risk_tier})</div>
              </div>
              <div>
                <div className="muted">Pairing</div>
                <div>{status.paired ? `Paired (${status.agent_id})` : "Not paired yet"}</div>
              </div>
              <div>
                <div className="muted">Local Git Hosts</div>
                <div>{status.git_accounts_count} encrypted account(s)</div>
              </div>
              <div>
                <div className="muted">Operation Records</div>
                <div>{status.operations_count ?? 0} event(s) stored locally</div>
              </div>
              <div>
                <div className="muted">Agent Logs</div>
                <div>{status.logs_count ?? 0} line(s) stored locally</div>
              </div>
            </div>
            {status.logs_dir ? (
              <div className="muted">
                Local logs directory: <code>{status.logs_dir}</code>
              </div>
            ) : null}
            <label className="field">
              <span>Server URL (graft-console)</span>
              <input
                value={cfg.console_url}
                placeholder="https://graft.example.com"
                onChange={(e) => setCfg({ ...cfg, console_url: e.target.value })}
              />
            </label>
            <div className="row">
              <button className="btn btn-primary" onClick={() => void saveConfig(cfg)}>Save</button>
              <button className="btn" onClick={() => void loadAll()}>Refresh</button>
              <button className="btn" onClick={() => setTab("activity")}>Open Activity &amp; Logs</button>
            </div>
          </div>
        ) : null}

        {tab === "activity" ? (
          <>
            <div className="card">
              <div className="row" style={{ justifyContent: "space-between" }}>
                <h1>Local Activity &amp; Logs</h1>
                <div className="row">
                  <label className="row muted" style={{ cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={autoRefresh}
                      onChange={(e) => setAutoRefresh(e.target.checked)}
                    />
                    Auto-refresh (3s)
                  </label>
                  <button className="btn" onClick={() => void loadActivity()}>Refresh</button>
                </div>
              </div>
              <p className="muted">
                Redacted locally before writing to disk. Equivalent CLI commands: <code>graft-agent history</code> and <code>graft-agent logs</code>.
              </p>
              <div className="row">
                <button
                  className={`btn ${activityView === "operations" ? "btn-primary" : ""}`}
                  onClick={() => setActivityView("operations")}
                >
                  Operations ({opsTotal})
                </button>
                <button
                  className={`btn ${activityView === "logs" ? "btn-primary" : ""}`}
                  onClick={() => setActivityView("logs")}
                >
                  Agent Logs ({logsTotal})
                </button>
              </div>
            </div>

            {activityView === "operations" ? (
              <div className="card">
                <div className="row">
                  <input
                    style={{ flex: 1, minWidth: 180 }}
                    placeholder="Filter tool, session, call_id, repo, argv..."
                    value={opsQuery}
                    onChange={(e) => setOpsQuery(e.target.value)}
                  />
                  <select value={opsStatus} onChange={(e) => setOpsStatus(e.target.value)}>
                    <option value="">All statuses</option>
                    <option value="ok">ok</option>
                    <option value="completed">completed</option>
                    <option value="error">error</option>
                    <option value="killed">killed</option>
                  </select>
                  {confirmClearOps ? (
                    <>
                      <button className="btn btn-danger" onClick={() => void clearOperations()}>Confirm Clear</button>
                      <button className="btn" onClick={() => setConfirmClearOps(false)}>Cancel</button>
                    </>
                  ) : (
                    <button className="btn btn-danger" onClick={() => setConfirmClearOps(true)}>Clear History</button>
                  )}
                </div>
                {opsPath ? <div className="muted">File: <code>{opsPath}</code></div> : null}
                {operations.length === 0 ? (
                  <p className="muted">No operation records match the current filter.</p>
                ) : (
                  operations.map((op) => {
                    const expanded = expandedOpId === op.id;
                    const label = op.tool ? `${op.event}: ${op.tool}` : op.event;
                    return (
                      <div className="op-item" key={op.id}>
                        <div className="list-item" style={{ border: "none", padding: 0 }}>
                          <div style={{ minWidth: 0, flex: 1 }}>
                            <div className="row">
                              <span className={`badge status-${op.status}`}>{op.status}</span>
                              <strong>{label}</strong>
                              {op.duration_ms ? <span className="muted">{op.duration_ms}ms</span> : null}
                              {op.risk_tier ? <span className="badge">Tier {op.risk_tier}</span> : null}
                            </div>
                            <div className="muted">
                              {formatTS(op.timestamp)}
                              {op.call_id ? ` · ${op.call_id}` : ""}
                              {op.workspace_id ? ` · ws=${op.workspace_id}` : ""}
                              {op.error_code ? ` · ${op.error_code}` : ""}
                            </div>
                          </div>
                          <button className="btn" onClick={() => setExpandedOpId(expanded ? null : op.id)}>
                            {expanded ? "Hide" : "Details"}
                          </button>
                        </div>
                        {expanded ? (
                          <div className="op-details">
                            {op.argv_preview ? <div><span className="muted">argv:</span> <code>{op.argv_preview}</code></div> : null}
                            {op.args_preview ? (
                              <div>
                                <div className="muted">args (redacted)</div>
                                <pre className="code-block">{op.args_preview}</pre>
                              </div>
                            ) : null}
                            {op.result_preview ? (
                              <div>
                                <div className="muted">result preview (redacted)</div>
                                <pre className="code-block">{op.result_preview}</pre>
                              </div>
                            ) : null}
                            {op.accessed_paths && op.accessed_paths.length > 0 ? (
                              <div className="muted">paths: {op.accessed_paths.join(", ")}</div>
                            ) : null}
                            {op.session_id ? <div className="muted">session_id: <code>{op.session_id}</code></div> : null}
                            {op.action ? <div className="muted">action: <code>{op.action}</code></div> : null}
                          </div>
                        ) : null}
                      </div>
                    );
                  })
                )}
              </div>
            ) : (
              <div className="card">
                <div className="row">
                  <input
                    style={{ flex: 1, minWidth: 180 }}
                    placeholder="Search log message or attributes..."
                    value={logQuery}
                    onChange={(e) => setLogQuery(e.target.value)}
                  />
                  <select value={logLevel} onChange={(e) => setLogLevel(e.target.value)}>
                    <option value="">All levels</option>
                    <option value="debug">debug+</option>
                    <option value="info">info+</option>
                    <option value="warn">warn+</option>
                    <option value="error">error</option>
                  </select>
                  {confirmClearLogs ? (
                    <>
                      <button className="btn btn-danger" onClick={() => void clearLogs()}>Confirm Clear</button>
                      <button className="btn" onClick={() => setConfirmClearLogs(false)}>Cancel</button>
                    </>
                  ) : (
                    <button className="btn btn-danger" onClick={() => setConfirmClearLogs(true)}>Clear Logs</button>
                  )}
                </div>
                {logsPath ? <div className="muted">File: <code>{logsPath}</code></div> : null}
                {logs.length === 0 ? (
                  <p className="muted">No log entries match the current filter.</p>
                ) : (
                  <div className="log-list">
                    {logs.map((entry, idx) => (
                      <div className="log-row" key={`${entry.time}-${idx}`}>
                        <span className="muted log-ts">{formatTS(entry.time)}</span>
                        <span className={`badge level-${entry.level.toLowerCase()}`}>{entry.level}</span>
                        <span className="log-msg">{entry.msg}</span>
                        {entry.attrs ? <code className="muted log-attrs">{JSON.stringify(entry.attrs)}</code> : null}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </>
        ) : null}

        {tab === "resources" && cfg ? (
          <>
            <div className="card">
              <h1>Memory &amp; Execution Limits</h1>
              <p className="muted">Enforced locally by graft-agent; the server can never raise these limits.</p>
              <div className="grid-2">
                <label className="field">
                  <span>Max Memory per Command (MB)</span>
                  <input
                    type="number"
                    min={128}
                    max={1048576}
                    value={cfg.resources.max_memory_mb}
                    onChange={(e) =>
                      setCfg({ ...cfg, resources: { ...cfg.resources, max_memory_mb: Number(e.target.value) } })
                    }
                  />
                </label>
                <label className="field">
                  <span>Sandbox tmpfs Size (MB, 0 = auto)</span>
                  <input
                    type="number"
                    min={0}
                    max={65536}
                    value={cfg.resources.tmpfs_mb}
                    onChange={(e) =>
                      setCfg({ ...cfg, resources: { ...cfg.resources, tmpfs_mb: Number(e.target.value) } })
                    }
                  />
                </label>
                <label className="field">
                  <span>Workspace Disk Quota (GB)</span>
                  <input
                    type="number"
                    min={1}
                    max={4096}
                    value={cfg.resources.max_disk_gb}
                    onChange={(e) =>
                      setCfg({ ...cfg, resources: { ...cfg.resources, max_disk_gb: Number(e.target.value) } })
                    }
                  />
                </label>
                <label className="field">
                  <span>Max Concurrent Commands</span>
                  <input
                    type="number"
                    min={1}
                    max={32}
                    value={cfg.max_exec_concurrency}
                    onChange={(e) => setCfg({ ...cfg, max_exec_concurrency: Number(e.target.value) })}
                  />
                </label>
                <label className="field">
                  <span>Command Timeout (seconds)</span>
                  <input
                    type="number"
                    min={5}
                    max={3600}
                    value={cfg.resources.command_timeout_seconds}
                    onChange={(e) =>
                      setCfg({ ...cfg, resources: { ...cfg.resources, command_timeout_seconds: Number(e.target.value) } })
                    }
                  />
                </label>
                <label className="field">
                  <span>Local Permission Ceiling</span>
                  <select
                    value={cfg.max_mode}
                    onChange={(e) => setCfg({ ...cfg, max_mode: e.target.value as AgentConfig["max_mode"] })}
                  >
                    <option value="read">Read only</option>
                    <option value="write">Read &amp; Write</option>
                    <option value="exec">Read, Write &amp; Exec</option>
                  </select>
                </label>
              </div>
            </div>

            <div className="card">
              <h2>Local Logging &amp; Retention</h2>
              <p className="muted">Controls rotation and redaction detail for local operations.jsonl and agent.log.</p>
              <div className="grid-2">
                <label className="field">
                  <span>Log Level</span>
                  <select
                    value={logging.level ?? "info"}
                    onChange={(e) =>
                      setCfg({
                        ...cfg,
                        logging: { ...logging, level: e.target.value as LoggingConfig["level"] },
                      })
                    }
                  >
                    <option value="debug">debug</option>
                    <option value="info">info</option>
                    <option value="warn">warn</option>
                    <option value="error">error</option>
                  </select>
                </label>
                <label className="field">
                  <span>Operation Payload Mode</span>
                  <select
                    value={logging.payload_mode ?? "preview"}
                    onChange={(e) =>
                      setCfg({
                        ...cfg,
                        logging: { ...logging, payload_mode: e.target.value as LoggingConfig["payload_mode"] },
                      })
                    }
                  >
                    <option value="metadata">metadata (no args/result body)</option>
                    <option value="preview">preview (redacted 2 KiB)</option>
                    <option value="full">full (redacted 16 KiB)</option>
                  </select>
                </label>
                <label className="field">
                  <span>Retention Days (1..365)</span>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    value={logging.retention_days ?? 30}
                    onChange={(e) =>
                      setCfg({ ...cfg, logging: { ...logging, retention_days: Number(e.target.value) } })
                    }
                  />
                </label>
                <label className="field">
                  <span>Max Single Log File (MB, 1..100)</span>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={logging.max_file_mb ?? 10}
                    onChange={(e) =>
                      setCfg({ ...cfg, logging: { ...logging, max_file_mb: Number(e.target.value) } })
                    }
                  />
                </label>
              </div>
              <div className="row">
                <button className="btn btn-primary" onClick={() => void saveConfig(cfg)}>Save Resource &amp; Logging Settings</button>
              </div>
            </div>
          </>
        ) : null}

        {tab === "directories" && cfg ? (
          <>
            <div className="card">
              <h1>Allowed Root Directories</h1>
              <p className="muted">When configured, mounted projects outside these directories are blocked locally.</p>
              {(cfg.allowed_roots ?? []).map((root) => (
                <div className="list-item" key={root}>
                  <code>{root}</code>
                  <button
                    className="btn btn-danger"
                    onClick={() => setCfg({ ...cfg, allowed_roots: (cfg.allowed_roots ?? []).filter((r) => r !== root) })}
                  >
                    Remove
                  </button>
                </div>
              ))}
              <div className="row">
                <button className="btn" onClick={() => void addAllowedRoot()}>Add Root Folder</button>
              </div>
            </div>

            <div className="card">
              <h2>Mounted Projects</h2>
              <p className="muted">Default `clone` isolates AI edits from your live working directory.</p>
              {(cfg.projects ?? []).map((proj, idx) => (
                <div className="list-item" key={`${proj.alias}-${idx}`}>
                  <div>
                    <strong>{proj.alias}</strong> <span className="badge">{proj.default_mode}</span>{" "}
                    <span className="badge">{proj.checkout_strategy ?? "clone"}</span>
                    <div className="muted">{proj.path}</div>
                  </div>
                  <button
                    className="btn btn-danger"
                    onClick={() => setCfg({ ...cfg, projects: (cfg.projects ?? []).filter((_, i) => i !== idx) })}
                  >
                    Remove
                  </button>
                </div>
              ))}
              <div className="row">
                <button className="btn" onClick={() => void addProject()}>Mount Project</button>
                <button className="btn btn-primary" onClick={() => void saveConfig(cfg)}>Save Directories</button>
              </div>
            </div>
          </>
        ) : null}

        {tab === "git" ? (
          <>
            <div className="card">
              <h1>Add GitHub / GitLab Account</h1>
              <p className="muted">Encrypted on disk in local git-hosts.enc (AES-256-GCM). Never sent to graft-server.</p>
              <div className="grid-2">
                <label className="field">
                  <span>Provider</span>
                  <select
                    value={newProvider}
                    onChange={(e) => {
                      const p = e.target.value as "github" | "gitlab";
                      setNewProvider(p);
                      setNewHost(p === "gitlab" ? "https://gitlab.com" : "https://github.com");
                    }}
                  >
                    <option value="github">GitHub / Enterprise</option>
                    <option value="gitlab">GitLab / Self-Hosted</option>
                  </select>
                </label>
                <label className="field">
                  <span>Host URL</span>
                  <input value={newHost} onChange={(e) => setNewHost(e.target.value)} />
                </label>
                <label className="field">
                  <span>Label</span>
                  <input value={newLabel} placeholder="Work GitLab" onChange={(e) => setNewLabel(e.target.value)} />
                </label>
                <label className="field">
                  <span>Personal Access Token</span>
                  <input type="password" value={newToken} onChange={(e) => setNewToken(e.target.value)} />
                </label>
              </div>
              <label className="field">
                <span>Repo Allowlist (comma-separated, optional)</span>
                <input value={newAllowlist} placeholder="org/repo, org/*" onChange={(e) => setNewAllowlist(e.target.value)} />
              </label>
              <div className="row">
                <button className="btn btn-primary" disabled={!newToken.trim()} onClick={() => void addGitAccount()}>
                  Save Encrypted Token
                </button>
              </div>
            </div>

            <div className="card">
              <h2>Configured Git Accounts</h2>
              {accounts.map((acc) => (
                <div className="list-item" key={acc.id}>
                  <div>
                    <strong>{acc.label}</strong> <span className="badge">{acc.provider}</span>{" "}
                    <span className="badge">{acc.status}</span>
                    <div className="muted">
                      {acc.host} · {acc.masked_hint}
                      {acc.username ? ` · @${acc.username}` : ""}
                    </div>
                  </div>
                  <div className="row">
                    <button className="btn" onClick={() => void window.graftDesktop.verifyGitAccount(acc.id).then(loadAll)}>
                      Verify
                    </button>
                    <button className="btn btn-danger" onClick={() => void window.graftDesktop.deleteGitAccount(acc.id).then(loadAll)}>
                      Delete
                    </button>
                  </div>
                </div>
              ))}
              {accounts.length === 0 ? <p className="muted">No GitHub or GitLab credentials stored yet.</p> : null}
            </div>
          </>
        ) : null}
      </main>
    </div>
  );
}
