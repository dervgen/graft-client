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

export interface GraftDesktopAPI {
  getStatus: () => Promise<unknown>;
  getConfig: () => Promise<AgentConfig>;
  saveConfig: (cfg: AgentConfig) => Promise<AgentConfig>;
  checkProject: (dirPath: string) => Promise<{ ok: boolean; path: string; is_git: boolean; alias: string }>;
  pickDirectory: () => Promise<string | null>;
  listGitAccounts: () => Promise<{ accounts: GitAccountSummary[] }>;
  addGitAccount: (input: {
    provider: "github" | "gitlab";
    host: string;
    label: string;
    token: string;
    repo_allowlist?: string[];
    is_default?: boolean;
  }) => Promise<GitAccountSummary>;
  verifyGitAccount: (id: string) => Promise<GitAccountSummary>;
  deleteGitAccount: (id: string) => Promise<{ ok: boolean }>;
  listOperations: (params?: {
    limit?: number;
    tool?: string;
    status?: string;
    session_id?: string;
    q?: string;
  }) => Promise<{ operations: OperationRecord[]; total: number; path: string }>;
  clearOperations: () => Promise<{ ok: boolean }>;
  listLogs: (params?: {
    limit?: number;
    level?: string;
    q?: string;
  }) => Promise<{ logs: LogEntry[]; total: number; path: string }>;
  clearLogs: () => Promise<{ ok: boolean }>;
}

declare global {
  interface Window {
    graftDesktop: GraftDesktopAPI;
  }
}
