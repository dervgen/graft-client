import { contextBridge, ipcRenderer } from "electron";

export interface ResourceConfig {
  max_memory_mb: number;
  tmpfs_mb: number;
  max_disk_gb: number;
  command_timeout_seconds: number;
  max_workspaces?: number;
  max_workdirs?: number;
  workspace_ttl_hours?: number;
  workspace_idle_ttl_hours?: number;
  auto_gc_interval_minutes?: number;
  auto_cleanup_merged_pr?: boolean;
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

export interface AutoUpdateConfig {
  mode?: "apply" | "notify" | "off";
  track?: "stable" | "canary";
  manifest_url?: string;
  check_interval_hours?: number;
  maintenance_window?: string;
  allow_prerelease?: boolean;
}

export interface AgentConfig {
  console_url: string;
  agent_id?: string;
  agent_name: string;
  data_dir?: string;
  max_mode: "read" | "write" | "exec";
  allow_unsandboxed_exec?: boolean;
  allow_remote_view?: boolean;
  max_exec_concurrency: number;
  auto_update?: AutoUpdateConfig;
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

export interface SessionRecord {
  session_id: string;
  agent_id?: string;
  workspace_id?: string;
  repo?: string;
  branch?: string;
  mode?: string;
  status: string;
  started_at: string;
  last_active_at: string;
  ended_at?: string;
  op_count: number;
  cmd_count: number;
  file_count: number;
  pr_count: number;
  last_error?: string;
}

export interface CommandRunRecord {
  id: string;
  operation_id: string;
  session_id?: string;
  workspace_id?: string;
  repo?: string;
  runner?: string;
  argv_preview?: string;
  exit_code?: number;
  duration_ms?: number;
  stdout_preview?: string;
  sandbox_tier?: string;
  status: string;
  started_at: string;
  finished_at: string;
}

export interface FileAccessRecord {
  id: number;
  operation_id: string;
  session_id?: string;
  workspace_id?: string;
  repo?: string;
  path: string;
  access_kind: string;
  created_at: string;
}

export interface PullRequestRecord {
  id: string;
  operation_id?: string;
  session_id?: string;
  workspace_id?: string;
  repo?: string;
  provider: string;
  branch?: string;
  base_branch?: string;
  pr_number?: number;
  pr_url?: string;
  title?: string;
  head_sha?: string;
  status: string;
  created_at: string;
  updated_at: string;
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

export interface PendingLocalApproval {
  approval_id: string;
  call_id: string;
  tool: string;
  rule_action?: string;
  rule_target?: string;
  summary: string;
  expires_at: string;
}

export interface DaemonEventPayload {
  event: string;
  data: unknown;
}

export type PairingState = "idle" | "pending" | "approved" | "denied" | "expired" | "error";

export interface PairingSnapshot {
  state: PairingState;
  user_code?: string;
  verification_uri?: string;
  console_url?: string;
  agent_name?: string;
  agent_id?: string;
  ephemeral?: boolean;
  approval_status?: string;
  expires_at?: string;
  error?: string;
}

export interface StartPairingInput {
  console_url?: string;
  agent_name?: string;
  max_mode?: "read" | "write" | "exec";
}

export interface AuthKeyPairingInput {
  auth_key: string;
  console_url?: string;
  agent_name?: string;
  max_mode?: "read" | "write" | "exec";
  ephemeral?: boolean;
  offline_gc_seconds?: number;
}

export interface RotateTokenResult {
  ok: boolean;
  device_id: string;
  expires_at?: string;
  prev_token_expires_at?: string;
}

export interface LogoutResult {
  ok: boolean;
  cleared_id?: string;
  remote_revoke_warning?: string;
}

export interface ConfigProposalDiff {
  path: string;
  before?: unknown;
  after?: unknown;
  classification: string;
  tier: number;
  restart_required?: boolean;
  reason?: string;
}

export interface ConfigProposal {
  id: string;
  user_id: string;
  agent_id: string;
  base_revision: number;
  patch: Record<string, unknown>;
  diff: ConfigProposalDiff[];
  risk_tier: number;
  reason?: string;
  status: "pending" | "approved" | "rejected" | "expired" | "cancelled";
  expires_at: string;
  created_at: string;
  decided_by?: string;
  decided_at?: string;
  approve_url: string;
}

export interface AgentIncident {
  id: string;
  occurred_at: string;
  last_occurred_at?: string;
  repeat_count?: number;
  source: string;
  kind: string;
  severity: "info" | "warn" | "error" | string;
  domain?: string;
  error_class?: string;
  summary_code?: string;
  dedup_key?: string;
  detail?: Record<string, unknown>;
}

export interface WorktreeGitStatus {
  dirty: boolean;
  dirty_files: number;
  unpushed_commits: number;
  disk_bytes: number;
}

export interface ManagedRoMount {
  alias: string;
  repo: string;
  source_workspace_id?: string;
  pinned_head_sha: string;
  root: string;
}

export interface WorktreeSummary {
  id: string;
  workdir_id: string;
  alias: string;
  repo: string;
  branch: string;
  base_sha: string;
  pinned_head_sha?: string;
  backend: string;
  root: string;
  pr_number?: number;
  pr_state?: string;
  created_at: string;
  last_used_at?: string;
  status?: WorktreeGitStatus;
}

export interface WorkdirSummary {
  id: string;
  purpose?: string;
  mode: string;
  pinned?: boolean;
  created_at: string;
  last_used_at?: string;
  expires_at?: string;
  disk_bytes: number;
  worktrees: WorktreeSummary[];
  ro_mounts: ManagedRoMount[];
}

export interface StorageCapabilities {
  default_backend: string;
  reflink_supported: boolean;
  reflink_error?: string;
  bwrap_overlay_supported: boolean;
  bwrap_overlay_error?: string;
  probe_duration_ms: number;
}

export interface StorageCapabilitiesResponse {
  sandbox_root: string;
  disk_free_bytes: number;
  capabilities: StorageCapabilities;
}

export interface PruneWorkdirsResult {
  removed_workdirs?: string[];
  pruned_snapshots?: Array<{ repo: string; sha: string }>;
  archived_patches?: string[];
  purged_trash_files?: string[];
  lru_evicted?: string[];
  reclaimed_bytes: number;
  disk_free_bytes?: number;
  dry_run: boolean;
}

export interface SandboxLimitsView {
  max_workspaces: number;
  max_workdirs: number;
  workspace_ttl_hours: number;
  workspace_idle_ttl_hours: number;
  auto_gc_interval_minutes: number;
  auto_cleanup_merged_pr: boolean;
}

export interface SandboxStatusResult {
  limits: SandboxLimitsView;
  workspaces_active: number;
  workspaces_sessions: number;
  workspaces_baselines: number;
  workspaces_expired: number;
  workspaces_merged: number;
  workspaces_pinned: number;
  workdirs_active: number;
  workdirs_expired: number;
  orphaned_dir_count: number;
  trash_file_count: number;
  workspace_utilization_pct: number;
  workdir_utilization_pct: number;
  workspaces_bytes: number;
  sandbox_bytes: number;
  trash_bytes: number;
  disk_free_bytes: number;
  soft_disk_free_bytes: number;
  hard_disk_free_bytes: number;
  last_gc_at?: string;
  next_gc_at?: string;
  last_gc_reclaimed_bytes?: number;
  last_gc_removed?: number;
  storage_capabilities?: StorageCapabilities;
}

export interface SandboxWorkspaceItem {
  id: string;
  kind: "session" | "baseline" | string;
  repo?: string;
  branch?: string;
  mode?: string;
  provider?: string;
  immutable?: boolean;
  pinned?: boolean;
  pr_number?: number;
  pr_state?: string;
  pr_url?: string;
  created_at: string;
  last_used_at: string;
  expires_at?: string;
  expired?: boolean;
  idle_hours?: number;
  dirty?: boolean;
  dirty_files?: number;
  unpushed_commits?: number;
  disk_bytes?: number;
  running?: boolean;
}

export interface SandboxWorkspaceListResult {
  workspaces: SandboxWorkspaceItem[];
  count: number;
  total_matched: number;
  offset: number;
  has_more: boolean;
  active_sessions: number;
  active_baselines: number;
  max_workspaces: number;
  workdirs?: WorkdirSummary[];
  workdirs_count: number;
  max_workdirs: number;
  orphaned_dirs?: string[];
}

export interface SandboxCleanupResult {
  scope: string;
  dry_run: boolean;
  removed_workspaces?: string[];
  removed_workdirs?: string[];
  removed_orphans?: string[];
  archived_patches?: string[];
  purged_trash_files?: string[];
  skipped?: Array<{ id: string; reason: string }>;
  reclaimed_bytes: number;
  disk_free_bytes?: number;
  active_workspaces_after: number;
  active_workdirs_after: number;
  max_workspaces: number;
  max_workdirs: number;
}

export interface SandboxTrashFile {
  name: string;
  size_bytes: number;
  modified_at: string;
}

export interface SandboxTrashListResult {
  files: SandboxTrashFile[];
  count: number;
  total_bytes: number;
}

const api = {
  getStatus: () => ipcRenderer.invoke("graft:getStatus"),
  daemonUp: () => ipcRenderer.invoke("graft:daemonUp"),
  daemonDown: () => ipcRenderer.invoke("graft:daemonDown"),
  daemonReload: (): Promise<{ ok: boolean; config: AgentConfig }> => ipcRenderer.invoke("graft:daemonReload"),
  checkUpdate: (): Promise<{ ok: boolean; requested: string }> => ipcRenderer.invoke("graft:checkUpdate"),
  applyUpdate: (): Promise<{ ok: boolean; requested: string }> => ipcRenderer.invoke("graft:applyUpdate"),
  listApprovals: (): Promise<{ approvals: PendingLocalApproval[] }> => ipcRenderer.invoke("graft:listApprovals"),
  decideApproval: (id: string, decision: "allow" | "deny"): Promise<{ ok: boolean }> =>
    ipcRenderer.invoke("graft:decideApproval", id, decision),
  listConfigProposals: (status?: string): Promise<{ proposals: ConfigProposal[]; console_url?: string; paired?: boolean }> =>
    ipcRenderer.invoke("graft:listConfigProposals", status),
  decideConfigProposal: (
    id: string,
    decision: "approve" | "reject",
    operatorToken: string,
  ): Promise<ConfigProposal> => ipcRenderer.invoke("graft:decideConfigProposal", id, decision, operatorToken),
  runNetcheck: (): Promise<Record<string, unknown>> => ipcRenderer.invoke("graft:runNetcheck"),
  generateBugreport: (): Promise<{ report_id: string; content: string }> =>
    ipcRenderer.invoke("graft:generateBugreport"),
  listIncidents: (limit?: number): Promise<{ incidents: AgentIncident[] }> =>
    ipcRenderer.invoke("graft:listIncidents", limit),
  restartWorker: (role?: "core" | "exec"): Promise<{ ok: boolean; role: string }> =>
    ipcRenderer.invoke("graft:restartWorker", role ?? "core"),
  listWorkdirs: (includeStatus = true): Promise<{ workdirs: WorkdirSummary[] }> =>
    ipcRenderer.invoke("graft:listWorkdirs", includeStatus),
  deleteWorkdir: (
    id: string,
    opts?: { force?: boolean; keep_branches?: boolean },
  ): Promise<{ deleted: boolean; workdir: unknown }> =>
    ipcRenderer.invoke("graft:deleteWorkdir", id, opts),
  deleteWorktree: (
    id: string,
    alias: string,
    opts?: { force?: boolean; keep_branch?: boolean },
  ): Promise<{ removed: boolean; alias: string; worktree: unknown; workdir: unknown }> =>
    ipcRenderer.invoke("graft:deleteWorktree", id, alias, opts),
  pruneWorkdirs: (input?: {
    scope?: "expired" | "merged" | "clean" | "all";
    dry_run?: boolean;
  }): Promise<PruneWorkdirsResult> => ipcRenderer.invoke("graft:pruneWorkdirs", input),
  getStorageCapabilities: (): Promise<StorageCapabilitiesResponse> =>
    ipcRenderer.invoke("graft:getStorageCapabilities"),
  getSandboxStatus: (): Promise<SandboxStatusResult> => ipcRenderer.invoke("graft:getSandboxStatus"),
  listSandboxWorkspaces: (params?: {
    kind?: string;
    repo?: string;
    state?: string;
    include_status?: boolean;
    limit?: number;
    offset?: number;
  }): Promise<SandboxWorkspaceListResult> => ipcRenderer.invoke("graft:listSandboxWorkspaces", params),
  cleanupSandbox: (input?: {
    scope?: string;
    workspace_ids?: string[];
    repo?: string;
    older_than_hours?: number;
    check_remote_pr?: boolean;
    force?: boolean;
    keep_branches?: boolean;
    dry_run?: boolean;
  }): Promise<SandboxCleanupResult> => ipcRenderer.invoke("graft:cleanupSandbox", input),
  deleteSandboxWorkspace: (
    id: string,
    opts?: { force?: boolean; keep_branches?: boolean; dry_run?: boolean },
  ): Promise<SandboxCleanupResult> => ipcRenderer.invoke("graft:deleteSandboxWorkspace", id, opts),
  pinSandboxWorkspace: (id: string, pinned: boolean): Promise<{ ok: boolean; id: string; pinned: boolean }> =>
    ipcRenderer.invoke("graft:pinSandboxWorkspace", id, pinned),
  extendSandboxTTL: (
    id: string,
    ttlHours: number,
  ): Promise<{ ok: boolean; id: string; ttl_hours: number; expires_at?: string }> =>
    ipcRenderer.invoke("graft:extendSandboxTTL", id, ttlHours),
  getSandboxLimits: (): Promise<SandboxLimitsView> => ipcRenderer.invoke("graft:getSandboxLimits"),
  setSandboxLimits: (patch: Partial<SandboxLimitsView>): Promise<SandboxLimitsView> =>
    ipcRenderer.invoke("graft:setSandboxLimits", patch),
  listSandboxTrash: (): Promise<SandboxTrashListResult> => ipcRenderer.invoke("graft:listSandboxTrash"),
  purgeSandboxTrash: (
    dryRun?: boolean,
  ): Promise<{ purged_files: string[]; count: number; reclaimed_bytes: number; dry_run: boolean }> =>
    ipcRenderer.invoke("graft:purgeSandboxTrash", dryRun),
  startPairing: (input?: StartPairingInput): Promise<PairingSnapshot> =>
    ipcRenderer.invoke("graft:startPairing", input),
  pairWithAuthKey: (input: AuthKeyPairingInput): Promise<PairingSnapshot> =>
    ipcRenderer.invoke("graft:pairWithAuthKey", input),
  getPairingStatus: (): Promise<PairingSnapshot> => ipcRenderer.invoke("graft:getPairingStatus"),
  cancelPairing: (): Promise<PairingSnapshot> => ipcRenderer.invoke("graft:cancelPairing"),
  rotateToken: (): Promise<RotateTokenResult> => ipcRenderer.invoke("graft:rotateToken"),
  logout: (): Promise<LogoutResult> => ipcRenderer.invoke("graft:logout"),
  startTunnel: () => ipcRenderer.invoke("graft:startTunnel"),
  stopTunnel: () => ipcRenderer.invoke("graft:stopTunnel"),
  openExternalURL: (url: string): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:openExternalURL", url),
  onDaemonEvent: (cb: (payload: DaemonEventPayload) => void): (() => void) => {
    const listener = (_ev: Electron.IpcRendererEvent, payload: DaemonEventPayload) => cb(payload);
    ipcRenderer.on("graft:daemonEvent", listener);
    return () => {
      ipcRenderer.removeListener("graft:daemonEvent", listener);
    };
  },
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
  listPlugins: (): Promise<{ plugins: unknown[]; catalog: unknown[] }> => ipcRenderer.invoke("graft:listPlugins"),
  addPluginPreset: (id: string, input?: { auth_mode?: string }): Promise<{ ok: boolean; id: string }> =>
    ipcRenderer.invoke("graft:addPluginPreset", id, input),
  togglePlugin: (id: string, enabled: boolean): Promise<{ ok: boolean; id: string; enabled: boolean }> =>
    ipcRenderer.invoke("graft:togglePlugin", id, enabled),
  loginPluginOAuth: (id: string): Promise<{ ok: boolean; id: string; status: unknown }> =>
    ipcRenderer.invoke("graft:loginPluginOAuth", id),
  logoutPluginOAuth: (id: string): Promise<{ ok: boolean; id: string }> =>
    ipcRenderer.invoke("graft:logoutPluginOAuth", id),
  removePlugin: (id: string): Promise<{ ok: boolean; id: string }> => ipcRenderer.invoke("graft:removePlugin", id),
  listOperations: (params?: {
    limit?: number;
    tool?: string;
    status?: string;
    session_id?: string;
    q?: string;
  }): Promise<{ operations: OperationRecord[]; total: number; path: string }> =>
    ipcRenderer.invoke("graft:listOperations", params),
  clearOperations: (): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:clearOperations"),
  listSessions: (params?: {
    limit?: number;
    workspace_id?: string;
    repo?: string;
    status?: string;
  }): Promise<{ sessions: SessionRecord[]; total: number; db_path: string }> =>
    ipcRenderer.invoke("graft:listSessions", params),
  listCommands: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    status?: string;
    q?: string;
  }): Promise<{ commands: CommandRunRecord[]; total: number; db_path: string }> =>
    ipcRenderer.invoke("graft:listCommands", params),
  listFiles: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    path?: string;
    kind?: string;
  }): Promise<{ files: FileAccessRecord[]; total: number; db_path: string }> =>
    ipcRenderer.invoke("graft:listFiles", params),
  listPRs: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    repo?: string;
    status?: string;
  }): Promise<{ pull_requests: PullRequestRecord[]; total: number; db_path: string }> =>
    ipcRenderer.invoke("graft:listPRs", params),
  listLogs: (params?: {
    limit?: number;
    level?: string;
    q?: string;
  }): Promise<{ logs: LogEntry[]; total: number; path: string }> => ipcRenderer.invoke("graft:listLogs", params),
  clearLogs: (): Promise<{ ok: boolean }> => ipcRenderer.invoke("graft:clearLogs"),
  getRTCStatus: (): Promise<{
    allow_remote_view: boolean;
    active_rtc_viewers: number;
    runtime_attached: boolean;
    sessions: Array<{
      session_id: string;
      started_at: string;
      live_subscribed: boolean;
      datachannel_open: boolean;
    }>;
  }> => ipcRenderer.invoke("graft:getRTCStatus"),
  rejectRTCViewers: (input?: {
    session_id?: string;
    disable_remote_view?: boolean;
  }): Promise<{
    ok: boolean;
    disconnected: number;
    closed_session_ids: string[];
    allow_remote_view: boolean;
  }> => ipcRenderer.invoke("graft:rejectRTCViewers", input),
};

contextBridge.exposeInMainWorld("graftDesktop", api);

declare global {
  interface Window {
    graftDesktop: typeof api;
  }
}
