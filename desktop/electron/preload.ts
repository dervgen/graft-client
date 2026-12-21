import { contextBridge, ipcRenderer } from "electron";

export interface ResourceConfig {
  max_memory_mb: number;
  tmpfs_mb: number;
  max_disk_gb: number;
  command_timeout_seconds: number;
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
};

contextBridge.exposeInMainWorld("graftDesktop", api);

declare global {
  interface Window {
    graftDesktop: typeof api;
  }
}
