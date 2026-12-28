import type {
  AgentConfig,
  AutoUpdateConfig,
  AutoUpdateStatus,
  DependencyHealth,
  HardwareSummary,
  LoggingConfig,
  PairingSnapshot,
} from "./env";

export type Tab = "overview" | "workdirs" | "proposals" | "plugins" | "activity" | "resources" | "directories" | "git";
export type ActivityView = "operations" | "sessions" | "commands" | "files" | "prs" | "logs";
export type ThemePreference = "system" | "light" | "dark";
export type ColorPalette = "indigo" | "teal" | "white" | "paper" | "sky" | "sage" | "rose";

export interface PaletteOption {
  id: ColorPalette;
  name: string;
  desc: string;
}

export const PALETTE_OPTIONS: PaletteOption[] = [
  { id: "indigo", name: "Graft Indigo", desc: "Unified brand" },
  { id: "teal", name: "Slate Teal", desc: "Cool neutral" },
  { id: "white", name: "Pure White", desc: "Minimal monochrome" },
  { id: "paper", name: "Warm Paper", desc: "Daylight alabaster" },
  { id: "sky", name: "Nordic Sky", desc: "Crisp frost blue" },
  { id: "sage", name: "Soft Sage", desc: "Botanical linen" },
  { id: "rose", name: "Dusty Rose", desc: "Muted blush" },
];

export interface AgentStatus {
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
  daemon?: boolean;
  supervised?: boolean;
  state?: string;
  paused?: boolean;
  last_error?: string;
  boot_epoch?: string;
  rtt_ms?: number;
  clock_skew_ms?: number;
  policy_revision?: number;
  token_expires_at?: string;
  health_warnings?: string[];
  dependencies?: Record<string, DependencyHealth>;
  active_calls?: number;
  active_rtc_viewers?: number;
  allow_remote_view?: boolean;
  pairing?: PairingSnapshot;
  tunnel_state?: string;
  tunnel_running?: boolean;
  tunnel_error?: string;
  connected_since?: string;
  external_tunnel_active?: boolean;
  auto_update?: AutoUpdateStatus;
  hardware_summary?: HardwareSummary;
  effective_labels?: Record<string, string>;
}

export const TAB_TITLES: Record<Tab, string> = {
  overview: "Overview — graft-agent",
  workdirs: "Sandbox Workdirs — graft-agent",
  proposals: "Config Proposals — graft-agent",
  plugins: "MCP Plugins — graft-agent",
  activity: "Activity & Logs — graft-agent",
  resources: "Resources & Logging — graft-agent",
  directories: "Directory Access — graft-agent",
  git: "GitHub / GitLab — graft-agent",
};

export const DEFAULT_AUTO_UPDATE: Required<Pick<AutoUpdateConfig, "mode" | "track" | "check_interval_hours" | "maintenance_window" | "allow_prerelease">> = {
  mode: "apply",
  track: "stable",
  check_interval_hours: 6,
  maintenance_window: "",
  allow_prerelease: false,
};

export const DEFAULT_LOGGING: Required<LoggingConfig> = {
  retention_days: 3,
  max_file_mb: 10,
  payload_mode: "preview",
  level: "info",
};

export const DEFAULT_SANDBOX_RESOURCES = {
  max_workspaces: 128,
  max_workdirs: 128,
  workspace_ttl_hours: 24,
  workspace_idle_ttl_hours: 12,
  auto_gc_interval_minutes: 10,
  auto_cleanup_merged_pr: true,
} as const;

export const THEME_STORAGE_KEY = "graft-color-scheme";
export const PALETTE_STORAGE_KEY = "graft-color-palette";

const VALID_PALETTES = new Set<ColorPalette>(["indigo", "teal", "white", "paper", "sky", "sage", "rose"]);

export function readStoredPalette(): ColorPalette {
  try {
    const val = window.localStorage.getItem(PALETTE_STORAGE_KEY) as ColorPalette | null;
    if (val && VALID_PALETTES.has(val)) return val;
  } catch {
    // Ignore storage failures.
  }
  return "indigo";
}

export function applyColorPalette(palette: ColorPalette): void {
  document.documentElement.dataset.palette = palette;
  try {
    if (palette === "indigo") {
      window.localStorage.removeItem(PALETTE_STORAGE_KEY);
    } else {
      window.localStorage.setItem(PALETTE_STORAGE_KEY, palette);
    }
  } catch {
    // Ignore storage failures.
  }
}

export function readStoredTheme(): ThemePreference {
  try {
    const val = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (val === "light" || val === "dark") return val;
  } catch {
    // Ignore storage failures.
  }
  return "system";
}

export function applyThemePreference(pref: ThemePreference): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", pref === "system" ? "light dark" : pref);
  }
  try {
    if (pref === "system") {
      window.localStorage.removeItem(THEME_STORAGE_KEY);
    } else {
      window.localStorage.setItem(THEME_STORAGE_KEY, pref);
    }
  } catch {
    // Ignore storage failures.
  }
}

export function formatTS(raw: string): string {
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function formatClock(ts: number): string {
  return new Date(ts).toISOString().slice(11, 19) + "Z";
}

export function formatDuration(ms?: number): string | null {
  if (typeof ms !== "number" || Number.isNaN(ms)) return null;
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(2)}s`;
}

export function formatBytes(bytes?: number): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function normalizeConfigSnapshot(cfg: AgentConfig | null): string {
  if (!cfg) return "";
  return JSON.stringify({
    ...cfg,
    auto_start: Boolean(cfg.auto_start),
    allow_remote_view: cfg.allow_remote_view !== false,
  });
}

export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export function statusTone(status: string): "ok" | "warn" | "danger" | "neutral" {
  const s = status.toLowerCase();
  if (s === "ok" || s === "completed" || s === "verified") return "ok";
  if (s === "warn" || s === "warning" || s === "unverified" || s === "pending") return "warn";
  if (s === "error" || s === "killed" || s === "failed") return "danger";
  return "neutral";
}

export function levelTone(level: string): "ok" | "warn" | "danger" | "neutral" {
  const l = level.toLowerCase();
  if (l === "error") return "danger";
  if (l === "warn" || l === "warning") return "warn";
  if (l === "info") return "ok";
  return "neutral";
}

export function formatJSONPreview(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function validateConfigDraft(cfg: AgentConfig): Record<string, string> {
  const errs: Record<string, string> = {};
  const url = cfg.console_url.trim();
  if (url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === "https:") {
        if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          errs.console_url = "Server URL must not contain userinfo, query, or fragment.";
        }
      } else if (parsed.protocol === "http:") {
        const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
        if (host !== "localhost" && host !== "127.0.0.1" && host !== "::1") {
          errs.console_url = "Remote Server URL must use https:// (http:// is allowed on loopback only).";
        } else if (parsed.username || parsed.password || parsed.search || parsed.hash) {
          errs.console_url = "Server URL must not contain userinfo, query, or fragment.";
        }
      } else {
        errs.console_url = "Server URL must start with https:// or loopback http://.";
      }
    } catch {
      errs.console_url = "Enter a valid URL, e.g. https://graft.example.com.";
    }
  }
  const mem = cfg.resources.max_memory_mb;
  if (!Number.isFinite(mem) || mem < 128 || mem > 1048576) {
    errs.max_memory_mb = "Must be between 128 and 1,048,576 MB.";
  }
  const tmpfs = cfg.resources.tmpfs_mb;
  if (!Number.isFinite(tmpfs) || tmpfs < 0 || tmpfs > 65536) {
    errs.tmpfs_mb = "Must be between 0 (auto) and 65,536 MB.";
  }
  const disk = cfg.resources.max_disk_gb;
  if (!Number.isFinite(disk) || disk < 1 || disk > 4096) {
    errs.max_disk_gb = "Must be between 1 and 4,096 GB.";
  }
  const conc = cfg.max_exec_concurrency;
  if (!Number.isFinite(conc) || conc < 1 || conc > 32) {
    errs.max_exec_concurrency = "Must be between 1 and 32 concurrent commands.";
  }
  const timeout = cfg.resources.command_timeout_seconds;
  if (!Number.isFinite(timeout) || timeout < 5 || timeout > 3600) {
    errs.command_timeout_seconds = "Must be between 5 and 3,600 seconds.";
  }
  const maxWorkspaces = cfg.resources.max_workspaces ?? DEFAULT_SANDBOX_RESOURCES.max_workspaces;
  if (!Number.isFinite(maxWorkspaces) || maxWorkspaces < 1 || maxWorkspaces > 512) {
    errs.max_workspaces = "Must be between 1 and 512 workspaces.";
  }
  const maxWorkdirs = cfg.resources.max_workdirs ?? DEFAULT_SANDBOX_RESOURCES.max_workdirs;
  if (!Number.isFinite(maxWorkdirs) || maxWorkdirs < 1 || maxWorkdirs > 512) {
    errs.max_workdirs = "Must be between 1 and 512 workdirs.";
  }
  const wsTTL = cfg.resources.workspace_ttl_hours ?? DEFAULT_SANDBOX_RESOURCES.workspace_ttl_hours;
  if (!Number.isFinite(wsTTL) || wsTTL < 1 || wsTTL > 720) {
    errs.workspace_ttl_hours = "Must be between 1 and 720 hours.";
  }
  const wsIdleTTL = cfg.resources.workspace_idle_ttl_hours ?? DEFAULT_SANDBOX_RESOURCES.workspace_idle_ttl_hours;
  if (!Number.isFinite(wsIdleTTL) || wsIdleTTL < 1 || wsIdleTTL > 720) {
    errs.workspace_idle_ttl_hours = "Must be between 1 and 720 hours.";
  }
  const gcInterval = cfg.resources.auto_gc_interval_minutes ?? DEFAULT_SANDBOX_RESOURCES.auto_gc_interval_minutes;
  if (!Number.isFinite(gcInterval) || gcInterval < 1 || gcInterval > 1440) {
    errs.auto_gc_interval_minutes = "Must be between 1 and 1,440 minutes.";
  }
  const retention = cfg.logging?.retention_days ?? DEFAULT_LOGGING.retention_days;
  if (!Number.isFinite(retention) || retention < 1 || retention > 3) {
    errs.retention_days = "Must be between 1 and 3 days.";
  }
  const maxFile = cfg.logging?.max_file_mb ?? DEFAULT_LOGGING.max_file_mb;
  if (!Number.isFinite(maxFile) || maxFile < 1 || maxFile > 100) {
    errs.max_file_mb = "Must be between 1 and 100 MB.";
  }
  const updInterval = cfg.auto_update?.check_interval_hours ?? DEFAULT_AUTO_UPDATE.check_interval_hours;
  if (!Number.isFinite(updInterval) || updInterval < 1 || updInterval > 168) {
    errs.update_interval_hours = "Must be between 1 and 168 hours.";
  }
  const updWindow = (cfg.auto_update?.maintenance_window ?? "").trim();
  if (updWindow && !/^([01]\d|2[0-3]):[0-5]\d-([01]\d|2[0-3]):[0-5]\d$/.test(updWindow)) {
    errs.maintenance_window = "Use local HH:MM-HH:MM format (e.g. 02:00-05:00).";
  }
  return errs;
}

export function validateHostURL(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "Host URL is required.";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return "Host URL must use https:// or http://.";
    }
    return null;
  } catch {
    return "Enter a valid URL, e.g. https://github.com.";
  }
}

export function validateExternalBrowserURL(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return "URL is required.";
  for (let i = 0; i < trimmed.length; i += 1) {
    const code = trimmed.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return "URL must not contain control characters.";
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.username || parsed.password || parsed.hash) {
      return "URL must not contain userinfo or fragments.";
    }
    if (parsed.protocol === "https:") return null;
    if (parsed.protocol === "http:") {
      const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      if (host === "localhost" || host === "127.0.0.1" || host === "::1") return null;
      return "Remote URLs must use https:// (http:// is allowed on loopback only).";
    }
    return "Only https:// or loopback http:// URLs may be opened.";
  } catch {
    return "Enter a valid URL.";
  }
}
