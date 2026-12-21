import { useCallback, useEffect, useState } from "react";
import type React from "react";

type Tab = "overview" | "resources" | "directories" | "git";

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
  git_accounts_count: number;
}

interface ResourceConfig {
  max_memory_mb: number;
  tmpfs_mb: number;
  max_disk_gb: number;
  command_timeout_seconds: number;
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

export function App(): React.JSX.Element {
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [cfg, setCfg] = useState<AgentConfig | null>(null);
  const [accounts, setAccounts] = useState<GitAccountSummary[]>([]);
  const [notice, setNotice] = useState<string>("");
  const [error, setError] = useState<string>("");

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

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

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

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">graft-agent</div>
        <button className={`nav-btn ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
          Overview
        </button>
        <button className={`nav-btn ${tab === "resources" ? "active" : ""}`} onClick={() => setTab("resources")}>
          Memory &amp; Resources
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
              All core security data (memory limits, directory allowlists, GitHub/GitLab PATs, and code) stays strictly on this machine.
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
            </div>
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
            </div>
          </div>
        ) : null}

        {tab === "resources" && cfg ? (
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
            <div className="row">
              <button className="btn btn-primary" onClick={() => void saveConfig(cfg)}>Save Resource Limits</button>
            </div>
          </div>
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
