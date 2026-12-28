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

export interface AutoUpdateStatus {
  mode: "apply" | "notify" | "off";
  track: "stable" | "canary";
  state: string;
  current_version: string;
  latest_version?: string;
  pending_version?: string;
  last_good_version?: string;
  last_check_at?: string;
  last_applied_at?: string;
  last_error?: string;
  failed_versions?: string[];
  update_available?: boolean;
  managed_externally?: boolean;
  read_only_binary?: boolean;
  check_interval_hours?: number;
}

export interface HardwareSummary {
  cpu_cores?: number;
  memory_gb?: number;
  gpu?: boolean;
  gpu_vendor?: string;
  gpu_model?: string;
  vram_mb?: number;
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
  auto_start?: boolean;
  resources: ResourceConfig;
  logging?: LoggingConfig;
  allowed_roots?: string[];
  projects?: ProjectConfig[];
  labels?: string[];
  node_labels?: Record<string, string>;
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

export interface PluginOAuthStatus {
  plugin_id: string;
  status: "not_logged_in" | "valid" | "expiring" | "auth_expired";
  issuer?: string;
  scopes?: string[];
  has_refresh: boolean;
  expires_at?: string;
  updated_at?: string;
  last_error?: string;
}

export interface LocalPluginSummary {
  id: string;
  enabled: boolean;
  transport: string;
  auth_mode: string;
  max_tier: string;
  url?: string;
  command?: string;
  preset_name?: string;
  category?: string;
  install_hint?: string;
  oauth_status?: PluginOAuthStatus;
}

export interface PluginPresetSummary {
  id: string;
  name: string;
  category: string;
  verified_level: string;
  transport: string;
  description: string;
  default_max_tier?: string;
  default_url?: string;
  auth_mode?: string;
  install_hint?: string;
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

export interface DependencyHealth {
  status: string;
  error_class?: string;
  host_kind?: string;
  retry_after_ms?: number;
  rate_limit_remain?: number;
  consecutive_failures?: number;
  failed_count?: number;
  restarts_1h?: number;
  free_disk_bytes?: number;
  clock_skew_ms?: number;
  audit_db_ok?: boolean;
  missing_tools?: string[];
  since?: string;
  last_ok_at?: string;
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

export interface GraftDesktopAPI {
  getStatus: () => Promise<unknown>;
  daemonUp?: () => Promise<unknown>;
  daemonDown?: () => Promise<unknown>;
  daemonReload?: () => Promise<{ ok: boolean; config: AgentConfig }>;
  checkUpdate?: () => Promise<{ ok: boolean; requested: string }>;
  applyUpdate?: () => Promise<{ ok: boolean; requested: string }>;
  listApprovals?: () => Promise<{ approvals: PendingLocalApproval[] }>;
  decideApproval?: (id: string, decision: "allow" | "deny") => Promise<{ ok: boolean }>;
  listConfigProposals?: (status?: string) => Promise<{ proposals: ConfigProposal[]; console_url?: string; paired?: boolean }>;
  decideConfigProposal?: (
    id: string,
    decision: "approve" | "reject",
    operatorToken: string,
  ) => Promise<ConfigProposal>;
  runNetcheck?: () => Promise<Record<string, unknown>>;
  generateBugreport?: () => Promise<{ report_id: string; content: string }>;
  listIncidents?: (limit?: number) => Promise<{ incidents: AgentIncident[] }>;
  restartWorker?: (role?: "core" | "exec") => Promise<{ ok: boolean; role: string }>;
  listWorkdirs?: (includeStatus?: boolean) => Promise<{ workdirs: WorkdirSummary[] }>;
  deleteWorkdir?: (
    id: string,
    opts?: { force?: boolean; keep_branches?: boolean },
  ) => Promise<{ deleted: boolean; workdir: unknown }>;
  deleteWorktree?: (
    id: string,
    alias: string,
    opts?: { force?: boolean; keep_branch?: boolean },
  ) => Promise<{ removed: boolean; alias: string; worktree: unknown; workdir: unknown }>;
  pruneWorkdirs?: (input?: {
    scope?: "expired" | "merged" | "clean" | "all";
    dry_run?: boolean;
  }) => Promise<PruneWorkdirsResult>;
  getStorageCapabilities?: () => Promise<StorageCapabilitiesResponse>;
  getSandboxStatus?: () => Promise<SandboxStatusResult>;
  listSandboxWorkspaces?: (params?: {
    kind?: string;
    repo?: string;
    state?: string;
    include_status?: boolean;
    limit?: number;
    offset?: number;
  }) => Promise<SandboxWorkspaceListResult>;
  cleanupSandbox?: (input?: {
    scope?: string;
    workspace_ids?: string[];
    repo?: string;
    older_than_hours?: number;
    check_remote_pr?: boolean;
    force?: boolean;
    keep_branches?: boolean;
    dry_run?: boolean;
  }) => Promise<SandboxCleanupResult>;
  deleteSandboxWorkspace?: (
    id: string,
    opts?: { force?: boolean; keep_branches?: boolean; dry_run?: boolean },
  ) => Promise<SandboxCleanupResult>;
  pinSandboxWorkspace?: (id: string, pinned: boolean) => Promise<{ ok: boolean; id: string; pinned: boolean }>;
  extendSandboxTTL?: (
    id: string,
    ttlHours: number,
  ) => Promise<{ ok: boolean; id: string; ttl_hours: number; expires_at?: string }>;
  getSandboxLimits?: () => Promise<SandboxLimitsView>;
  setSandboxLimits?: (patch: Partial<SandboxLimitsView>) => Promise<SandboxLimitsView>;
  listSandboxTrash?: () => Promise<SandboxTrashListResult>;
  purgeSandboxTrash?: (
    dryRun?: boolean,
  ) => Promise<{ purged_files: string[]; count: number; reclaimed_bytes: number; dry_run: boolean }>;
  onDaemonEvent?: (cb: (payload: DaemonEventPayload) => void) => () => void;
  startPairing?: (input?: StartPairingInput) => Promise<PairingSnapshot>;
  pairWithAuthKey?: (input: AuthKeyPairingInput) => Promise<PairingSnapshot>;
  getPairingStatus?: () => Promise<PairingSnapshot>;
  cancelPairing?: () => Promise<PairingSnapshot>;
  rotateToken?: () => Promise<RotateTokenResult>;
  logout?: () => Promise<LogoutResult>;
  startTunnel?: () => Promise<unknown>;
  stopTunnel?: () => Promise<unknown>;
  openExternalURL?: (url: string) => Promise<{ ok: boolean }>;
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
  listPlugins?: () => Promise<{ plugins: LocalPluginSummary[]; catalog: PluginPresetSummary[] }>;
  addPluginPreset?: (id: string, input?: { auth_mode?: string }) => Promise<{ ok: boolean; id: string }>;
  togglePlugin?: (id: string, enabled: boolean) => Promise<{ ok: boolean; id: string; enabled: boolean }>;
  loginPluginOAuth?: (id: string) => Promise<{ ok: boolean; id: string; status: PluginOAuthStatus }>;
  logoutPluginOAuth?: (id: string) => Promise<{ ok: boolean; id: string }>;
  removePlugin?: (id: string) => Promise<{ ok: boolean; id: string }>;
  listOperations: (params?: {
    limit?: number;
    tool?: string;
    status?: string;
    session_id?: string;
    q?: string;
  }) => Promise<{ operations: OperationRecord[]; total: number; path: string }>;
  clearOperations: () => Promise<{ ok: boolean }>;
  listSessions: (params?: {
    limit?: number;
    workspace_id?: string;
    repo?: string;
    status?: string;
  }) => Promise<{ sessions: SessionRecord[]; total: number; db_path: string }>;
  listCommands: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    status?: string;
    q?: string;
  }) => Promise<{ commands: CommandRunRecord[]; total: number; db_path: string }>;
  listFiles: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    path?: string;
    kind?: string;
  }) => Promise<{ files: FileAccessRecord[]; total: number; db_path: string }>;
  listPRs: (params?: {
    limit?: number;
    session_id?: string;
    workspace_id?: string;
    repo?: string;
    status?: string;
  }) => Promise<{ pull_requests: PullRequestRecord[]; total: number; db_path: string }>;
  listLogs: (params?: {
    limit?: number;
    level?: string;
    q?: string;
  }) => Promise<{ logs: LogEntry[]; total: number; path: string }>;
  clearLogs: () => Promise<{ ok: boolean }>;
  getRTCStatus?: () => Promise<{
    allow_remote_view: boolean;
    active_rtc_viewers: number;
    runtime_attached: boolean;
    sessions: Array<{
      session_id: string;
      started_at: string;
      live_subscribed: boolean;
      datachannel_open: boolean;
    }>;
  }>;
  rejectRTCViewers?: (input?: {
    session_id?: string;
    disable_remote_view?: boolean;
  }) => Promise<{
    ok: boolean;
    disconnected: number;
    closed_session_ids: string[];
    allow_remote_view: boolean;
  }>;
}

declare global {
  interface Window {
    graftDesktop: GraftDesktopAPI;
  }
}
