import { contextBridge, ipcRenderer } from "electron";

export interface ResourceConfig {
  max_memory_mb: number;
  tmpfs_mb: number;
  max_disk_gb: number;
  command_timeout_seconds: number;
}

export interface LoggingConfig {
  retention_days?: number;
  max_file_mb?: number;
  payload_mode?: "metadata" | "preview" | "full";
  level?: "debug" | "info" | "warn" | "error";
}

export interface ProjectConfig {
  alias: string;
  path: string;
  default_mode: "read" | "write" | "exec";
  checkout_strategy?: "clone" | "direct";
}

export interface AgentConfig {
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

export interface OperationRecord {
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

export interface LogEntry {
  time: string;
  level: string;
  msg: string;
  attrs?: Record<string, unknown>;
}

export interface GitAccountSummary {
  id: string;
  provider: "github" | "gitlab";
  host: string;
  label: string;
  masked_hint: string;
  username?: string;
  repo_allowlist?: string[];
  is_default?: boolean;
  status: string;
  last_error?: string;
}

const api = {
  getStatus: () => ipcRenderer.invoke("graft:getStatus"),
  getConfig: (): Promise<AgentConfig> => ipcRenderer.invoke("graft:getConfig"),
  saveConfig: (cfg: AgentConfig): Promise<AgentConfig> => ipcRenderer.invoke("graft:saveConfig", cfg),
  checkProject: (dirPath: string): Promise<{ ok: boolean; path: string; is_git: boolean; alias: string }> =>
    ipcRenderer.invoke("graft:checkProject", dirPath),
  pickDirectory: (): Promise<string | null> => ipcRenderer.invoke("graft:pickDirectory"),
  listGitAccounts: (): Promise<{ accounts: GitAccountSummary[] }> => ipcRenderer.invoke("graft:listGitAccounts"),
  addGitAccount: (input: {
    provider: "github" | "gitlab";
    host: string;
    label: string;
    token: string;
    repo_allowlist?: string[];
    is_default?: boolean;
  }): Promise<GitAccountSummary> => ipcRenderer.invoke("graft:addGitAccount", input),
  verifyGitAccount: (id: string): Promise<GitAccountSummary> => ipcRenderer.invoke("graft:verifyGitAccount", id),
  deleteGitAccount: (id: string): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:deleteGitAccount", id),
  listOperations: (params?: {
    limit?: number;
    tool?: string;
    status?: string;
    session_id?: string;
    q?: string;
  }): Promise<{ operations: OperationRecord[]; total: number; path: string }> =>
    ipcRenderer.invoke("graft:listOperations", params),
  clearOperations: (): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:clearOperations"),
  listLogs: (params?: {
    limit?: number;
    level?: string;
    q?: string;
  }): Promise<{ logs: LogEntry[]; total: number; path: string }> => ipcRenderer.invoke("graft:listLogs", params),
  clearLogs: (): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:clearLogs"),
};

contextBridge.exposeInMainWorld("graftDesktop", api);

declare global {
  interface Window {
    graftDesktop: typeof api;
  }
}
