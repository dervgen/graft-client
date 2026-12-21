import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import type {
  AgentConfig,
  CommandRunRecord,
  FileAccessRecord,
  GitAccountSummary,
  LogEntry,
  OperationRecord,
  ProjectConfig,
  PullRequestRecord,
  SessionRecord,
} from "./env";
import {
  BrandMark,
  IconActivity,
  IconAlertCircle,
  IconArrowRight,
  IconCheck,
  IconChevron,
  IconCopy,
  IconEye,
  IconEyeOff,
  IconFolder,
  IconInfo,
  IconKey,
  IconLock,
  IconMonitor,
  IconMoon,
  IconOverview,
  IconPlus,
  IconRefresh,
  IconSearch,
  IconShield,
  IconSliders,
  IconSun,
  IconTerminal,
  IconTrash,
  IconWarning,
  IconX,
} from "./icons";
import {
  DEFAULT_LOGGING,
  PALETTE_OPTIONS,
  PALETTE_STORAGE_KEY,
  TAB_TITLES,
  THEME_STORAGE_KEY,
  applyColorPalette,
  applyThemePreference,
  errorMessage,
  formatClock,
  formatDuration,
  formatJSONPreview,
  formatTS,
  levelTone,
  normalizeConfigSnapshot,
  readStoredPalette,
  readStoredTheme,
  statusTone,
  validateConfigDraft,
  validateHostURL,
  type ActivityView,
  type AgentStatus,
  type ColorPalette,
  type Tab,
  type ThemePreference,
} from "./types";

interface BannerNotice {
  tone: "success" | "info" | "warn";
  text: string;
}

const NAV_ITEMS: Array<{ id: Tab; label: string; icon: React.JSX.Element }> = [
  { id: "overview", label: "Overview", icon: <IconOverview /> },
  { id: "activity", label: "Activity & Logs", icon: <IconActivity /> },
  { id: "resources", label: "Resources & Logging", icon: <IconSliders /> },
  { id: "directories", label: "Directory Access", icon: <IconFolder /> },
  { id: "git", label: "GitHub / GitLab", icon: <IconKey /> },
];

const MODE_OPTIONS: Array<{
  value: AgentConfig["max_mode"];
  title: string;
  desc: string;
}> = [
  { value: "read", title: "Read only", desc: "Browse and search files without edits or commands." },
  { value: "write", title: "Read & Write", desc: "Allow scoped file edits inside mounted workspaces." },
  { value: "exec", title: "Read, Write & Exec", desc: "Allow sandboxed commands up to local limits." },
];

export function App(): React.JSX.Element {
  const [tab, setTab] = useState<Tab>("overview");
  const [theme, setTheme] = useState<ThemePreference>(() => readStoredTheme());
  const [palette, setPalette] = useState<ColorPalette>(() => readStoredPalette());

  const [systemDark, setSystemDark] = useState<boolean>(() =>
    typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches,
  );
  const [status, setStatus] = useState<AgentStatus | null>(null);
  const [cfg, setCfg] = useState<AgentConfig | null>(null);
  const [savedCfgSnapshot, setSavedCfgSnapshot] = useState<string>("");
  const [accounts, setAccounts] = useState<GitAccountSummary[]>([]);
  const [initialLoading, setInitialLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [saving, setSaving] = useState(false);

  const [bridgeMissing, setBridgeMissing] = useState(false);
  const [notice, setNotice] = useState<BannerNotice | null>(null);
  const [error, setError] = useState<string>("");
  const [cfgErrors, setCfgErrors] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string>("");
  const copyTimerRef = useRef<number | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  const [activityView, setActivityView] = useState<ActivityView>("operations");
  const [operations, setOperations] = useState<OperationRecord[]>([]);
  const [opsTotal, setOpsTotal] = useState(0);
  const [opsPath, setOpsPath] = useState("");
  const [sessions, setSessions] = useState<SessionRecord[]>([]);
  const [sessionsTotal, setSessionsTotal] = useState(0);
  const [commands, setCommands] = useState<CommandRunRecord[]>([]);
  const [commandsTotal, setCommandsTotal] = useState(0);
  const [fileAccesses, setFileAccesses] = useState<FileAccessRecord[]>([]);
  const [filesTotal, setFilesTotal] = useState(0);
  const [pullRequests, setPullRequests] = useState<PullRequestRecord[]>([]);
  const [prsTotal, setPrsTotal] = useState(0);
  const [opsQuery, setOpsQuery] = useState("");
  const [opsStatus, setOpsStatus] = useState("");
  const [expandedOpId, setExpandedOpId] = useState<string | null>(null);
  const [confirmClearOps, setConfirmClearOps] = useState(false);
  const [clearingOps, setClearingOps] = useState(false);

  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [logsTotal, setLogsTotal] = useState(0);
  const [logsPath, setLogsPath] = useState("");
  const [logLevel, setLogLevel] = useState("");
  const [logQuery, setLogQuery] = useState("");
  const [confirmClearLogs, setConfirmClearLogs] = useState(false);
  const [clearingLogs, setClearingLogs] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [lastActivityAt, setLastActivityAt] = useState<number | null>(null);
  const [loadingActivity, setLoadingActivity] = useState(false);

  const [newProvider, setNewProvider] = useState<"github" | "gitlab">("github");
  const [newHost, setNewHost] = useState("https://github.com");
  const [newLabel, setNewLabel] = useState("");
  const [newToken, setNewToken] = useState("");
  const [newAllowlist, setNewAllowlist] = useState("");
  const [showToken, setShowToken] = useState(false);
  const [gitErrors, setGitErrors] = useState<Record<string, string>>({});
  const [addingGit, setAddingGit] = useState(false);
  const [busyGitId, setBusyGitId] = useState<string | null>(null);
  const [confirmDeleteGitId, setConfirmDeleteGitId] = useState<string | null>(null);

  const mainRef = useRef<HTMLElement | null>(null);
  const hostInputRef = useRef<HTMLInputElement | null>(null);
  const tokenInputRef = useRef<HTMLInputElement | null>(null);
  const activityTabRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const showNotice = useCallback((next: BannerNotice) => {
    setNotice(next);
    if (noticeTimerRef.current !== null) {
      window.clearTimeout(noticeTimerRef.current);
    }
    noticeTimerRef.current = window.setTimeout(() => setNotice(null), 5000);
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      if (noticeTimerRef.current !== null) window.clearTimeout(noticeTimerRef.current);
    };
  }, []);

  useEffect(() => {
    applyThemePreference(theme);
  }, [theme]);

  useEffect(() => {
    applyColorPalette(palette);
  }, [palette]);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (ev: MediaQueryListEvent) => setSystemDark(ev.matches);
    mq.addEventListener("change", onChange);
    return () => mq.removeEventListener("change", onChange);
  }, []);

  useEffect(() => {
    const onStorage = (ev: StorageEvent) => {
      if (ev.key === THEME_STORAGE_KEY) {
        setTheme(readStoredTheme());
      } else if (ev.key === PALETTE_STORAGE_KEY) {
        setPalette(readStoredPalette());
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  useEffect(() => {
    document.title = TAB_TITLES[tab];
  }, [tab]);

  const isDirty = useMemo(() => {
    if (!cfg || !savedCfgSnapshot) return false;
    return normalizeConfigSnapshot(cfg) !== savedCfgSnapshot;
  }, [cfg, savedCfgSnapshot]);

  const loadAll = useCallback(async (isInitial = false) => {
    if (isInitial) {
      setInitialLoading(true);
    } else {
      setRefreshing(true);
    }
    setError("");
    if (typeof window === "undefined" || !window.graftDesktop) {
      setBridgeMissing(true);
      setError("Local desktop bridge unavailable. Launch this console from graft-agent desktop.");
      setInitialLoading(false);
      setRefreshing(false);
      return;
    }
    setBridgeMissing(false);
    try {
      const [st, c, git] = await Promise.all([
        window.graftDesktop.getStatus() as Promise<AgentStatus>,
        window.graftDesktop.getConfig(),
        window.graftDesktop.listGitAccounts(),
      ]);
      setStatus(st);
      setCfg(c);
      setSavedCfgSnapshot(normalizeConfigSnapshot(c));
      setCfgErrors({});
      setAccounts(git.accounts ?? []);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setInitialLoading(false);
      setRefreshing(false);
    }
  }, []);

  const loadActivity = useCallback(async () => {
    setLoadingActivity(true);
    try {
      const results = await Promise.allSettled([
        window.graftDesktop.listOperations({
          limit: 100,
          ...(opsStatus ? { status: opsStatus } : {}),
          ...(opsQuery.trim() ? { q: opsQuery.trim() } : {}),
        }),
        window.graftDesktop.listSessions({ limit: 100 }),
        window.graftDesktop.listCommands({ limit: 100 }),
        window.graftDesktop.listFiles({ limit: 100 }),
        window.graftDesktop.listPRs({ limit: 100 }),
        window.graftDesktop.listLogs({
          limit: 200,
          ...(logLevel ? { level: logLevel } : {}),
          ...(logQuery.trim() ? { q: logQuery.trim() } : {}),
        }),
      ]);
      const [opsR, sessR, cmdR, fileR, prR, logsR] = results;
      const errors: string[] = [];
      if (opsR.status === "fulfilled") {
        setOperations(opsR.value.operations ?? []);
        setOpsTotal(opsR.value.total ?? 0);
        setOpsPath(opsR.value.path ?? "");
      } else {
        errors.push(`operations: ${errorMessage(opsR.reason)}`);
      }
      if (sessR.status === "fulfilled") {
        setSessions(sessR.value.sessions ?? []);
        setSessionsTotal(sessR.value.total ?? 0);
      } else {
        errors.push(`sessions: ${errorMessage(sessR.reason)}`);
      }
      if (cmdR.status === "fulfilled") {
        setCommands(cmdR.value.commands ?? []);
        setCommandsTotal(cmdR.value.total ?? 0);
      } else {
        errors.push(`commands: ${errorMessage(cmdR.reason)}`);
      }
      if (fileR.status === "fulfilled") {
        setFileAccesses(fileR.value.files ?? []);
        setFilesTotal(fileR.value.total ?? 0);
      } else {
        errors.push(`files: ${errorMessage(fileR.reason)}`);
      }
      if (prR.status === "fulfilled") {
        setPullRequests(prR.value.pull_requests ?? []);
        setPrsTotal(prR.value.total ?? 0);
      } else {
        errors.push(`prs: ${errorMessage(prR.reason)}`);
      }
      if (logsR.status === "fulfilled") {
        setLogs(logsR.value.logs ?? []);
        setLogsTotal(logsR.value.total ?? 0);
        setLogsPath(logsR.value.path ?? "");
      } else {
        errors.push(`logs: ${errorMessage(logsR.reason)}`);
      }
      setLastActivityAt(Date.now());
      if (errors.length > 0) {
        setError(errors.join("; "));
      }
    } finally {
      setLoadingActivity(false);
    }
  }, [logLevel, logQuery, opsQuery, opsStatus]);

  useEffect(() => {
    void loadAll(true);
  }, [loadAll]);

  useEffect(() => {
    if (tab !== "activity") return;
    void loadActivity();
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadActivity();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadActivity, tab]);

  const handleCopy = useCallback(async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedKey(""), 1800);
      showNotice({ tone: "info", text: `Copied ${key} to clipboard.` });
    } catch (err) {
      setError(`Could not copy to clipboard: ${errorMessage(err)}`);
    }
  }, [showNotice]);

  const saveConfig = async (next: AgentConfig, successText = "Settings saved locally.") => {
    const fieldErrors = validateConfigDraft(next);
    const firstErr = Object.values(fieldErrors)[0];
    if (firstErr) {
      setCfgErrors(fieldErrors);
      setError(`Please fix the configuration error: ${firstErr}`);
      return;
    }
    setCfgErrors({});
    setError("");
    setSaving(true);
    try {
      const saved = await window.graftDesktop.saveConfig(next);
      setCfg(saved);
      setSavedCfgSnapshot(normalizeConfigSnapshot(saved));
      showNotice({ tone: "success", text: successText });
      const [st, git] = await Promise.all([
        window.graftDesktop.getStatus() as Promise<AgentStatus>,
        window.graftDesktop.listGitAccounts(),
      ]);
      setStatus(st);
      setAccounts(git.accounts ?? []);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const discardChanges = () => {
    if (!savedCfgSnapshot) return;
    try {
      setCfg(JSON.parse(savedCfgSnapshot) as AgentConfig);
      setCfgErrors({});
      setError("");
      showNotice({ tone: "info", text: "Unsaved changes discarded." });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const clearCfgError = (key: string) => {
    setCfgErrors((prev) => {
      if (!prev[key]) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const addAllowedRoot = async () => {
    if (!cfg) return;
    setError("");
    try {
      const picked = await window.graftDesktop.pickDirectory();
      if (!picked) return;
      const roots = Array.from(new Set([...(cfg.allowed_roots ?? []), picked]));
      setCfg({ ...cfg, allowed_roots: roots });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const addProject = async () => {
    if (!cfg) return;
    setError("");
    try {
      const picked = await window.graftDesktop.pickDirectory();
      if (!picked) return;
      const check = await window.graftDesktop.checkProject(picked);
      const existingAliases = new Set((cfg.projects ?? []).map((p) => p.alias));
      let alias = check.alias;
      let suffix = 2;
      while (existingAliases.has(alias)) {
        alias = `${check.alias}-${suffix++}`;
      }
      const next: ProjectConfig = {
        alias,
        path: check.path,
        default_mode: "read",
        checkout_strategy: "clone",
      };
      setCfg({ ...cfg, projects: [...(cfg.projects ?? []), next] });
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const updateProject = (idx: number, patch: Partial<ProjectConfig>) => {
    if (!cfg) return;
    const nextProjects = (cfg.projects ?? []).map((p, i) => (i === idx ? { ...p, ...patch } : p));
    setCfg({ ...cfg, projects: nextProjects });
  };

  const addGitAccount = async (ev: React.FormEvent) => {
    ev.preventDefault();
    const errs: Record<string, string> = {};
    const hostErr = validateHostURL(newHost);
    if (hostErr) errs.host = hostErr;
    if (!newToken.trim()) errs.token = "Personal Access Token is required.";
    if (Object.keys(errs).length > 0) {
      setGitErrors(errs);
      if (errs.host) hostInputRef.current?.focus();
      else if (errs.token) tokenInputRef.current?.focus();
      return;
    }

    setGitErrors({});
    setError("");
    setAddingGit(true);
    try {
      const allowlist = newAllowlist
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await window.graftDesktop.addGitAccount({
        provider: newProvider,
        host: newHost.trim(),
        label: newLabel.trim() || `${newProvider === "gitlab" ? "GitLab" : "GitHub"} (${new URL(newHost.trim()).hostname})`,
        token: newToken.trim(),
        repo_allowlist: allowlist,
      });
      setNewToken("");
      setNewLabel("");
      setNewAllowlist("");
      setShowToken(false);
      showNotice({ tone: "success", text: "Credential encrypted locally in git-hosts.enc." });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAddingGit(false);
    }
  };

  const handleVerifyGit = async (acc: GitAccountSummary) => {
    setBusyGitId(acc.id);
    setError("");
    try {
      const updated = await window.graftDesktop.verifyGitAccount(acc.id);
      if (updated.status === "verified") {
        showNotice({ tone: "success", text: `Verified ${acc.label}${updated.username ? ` (@${updated.username})` : ""}.` });
      } else {
        showNotice({ tone: "warn", text: `${acc.label} status: ${updated.status}${updated.last_error ? ` — ${updated.last_error}` : ""}` });
      }
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyGitId(null);
    }
  };

  const handleDeleteGit = async (acc: GitAccountSummary) => {
    setBusyGitId(acc.id);
    setError("");
    try {
      await window.graftDesktop.deleteGitAccount(acc.id);
      setConfirmDeleteGitId(null);
      showNotice({ tone: "info", text: `Deleted local credential "${acc.label}".` });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyGitId(null);
    }
  };

  const clearOperations = async () => {
    setClearingOps(true);
    setError("");
    try {
      await window.graftDesktop.clearOperations();
      setConfirmClearOps(false);
      setExpandedOpId(null);
      showNotice({ tone: "info", text: "Operation history cleared." });
      await Promise.all([loadActivity(), loadAll(false)]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setClearingOps(false);
    }
  };

  const clearLogs = async () => {
    setClearingLogs(true);
    setError("");
    try {
      await window.graftDesktop.clearLogs();
      setConfirmClearLogs(false);
      showNotice({ tone: "info", text: "Agent log file cleared." });
      await Promise.all([loadActivity(), loadAll(false)]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setClearingLogs(false);
    }
  };

  const handleActivityTabKeyDown = (ev: React.KeyboardEvent, idx: number) => {
    const views: ActivityView[] = ["operations", "sessions", "commands", "files", "prs", "logs"];
    let nextIdx = -1;
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") nextIdx = (idx + 1) % views.length;
    else if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") nextIdx = (idx - 1 + views.length) % views.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = views.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      setActivityView(views[nextIdx]!);
      activityTabRefs.current[nextIdx]?.focus();
    }
  };

  const switchTab = (next: Tab) => {
    setTab(next);
    setConfirmClearOps(false);
    setConfirmClearLogs(false);
    setConfirmDeleteGitId(null);
  };

  const logging = { ...DEFAULT_LOGGING, ...(cfg?.logging ?? {}) };
  const hasOpsFilter = Boolean(opsQuery.trim() || opsStatus);
  const hasLogsFilter = Boolean(logQuery.trim() || logLevel);
  const dirtyTabs = isDirty && (tab === "overview" || tab === "resources" || tab === "directories");

  return (
    <div className="shell">
      <a
        href="#main-content"
        className="skip-link visually-hidden"
        onClick={(e) => {
          e.preventDefault();
          mainRef.current?.focus();
        }}
      >
        Skip to main content
      </a>

      <aside className="sidebar" aria-label="Workspace sidebar">
        <div className="brand-header">
          <BrandMark />
          <div className="brand-copy">
            <span className="brand-name">graft-agent</span>
            <span className="brand-sub">Local Console</span>
          </div>
        </div>

        <nav className="nav-list" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
            const active = tab === item.id;
            const badge =
              item.id === "git" && accounts.length > 0
                ? String(accounts.length)
                : item.id === "directories" && (cfg?.projects?.length ?? 0) > 0
                  ? String(cfg?.projects?.length ?? 0)
                  : null;
            const showDirtyDot = isDirty && (item.id === "overview" || item.id === "resources" || item.id === "directories");
            return (
              <button
                key={item.id}
                type="button"
                className="nav-btn"
                aria-current={active ? "page" : undefined}
                onClick={() => switchTab(item.id)}
              >
                <span className="nav-btn-lead">
                  {item.icon}
                  <span className="nav-btn-label">{item.label}</span>
                </span>
                {showDirtyDot ? (
                  <>
                    <span className="nav-dot" title="Unsaved changes" aria-hidden="true" />
                    <span className="visually-hidden"> (unsaved changes)</span>
                  </>
                ) : badge ? (
                  <span className="nav-count">{badge}</span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-status">
            <span className="status-dot-label">
              <span
                className={`status-dot ${status?.paired ? "status-dot--ok" : bridgeMissing ? "status-dot--warn" : "status-dot--warn"}`}
                aria-hidden="true"
              />
              <span>
                {status
                  ? status.paired
                    ? "Paired"
                    : "Unpaired"
                  : bridgeMissing
                    ? "Unavailable"
                    : "Connecting"}
              </span>
            </span>
            {status?.version ? <span className="mono tabular">v{status.version}</span> : null}
          </div>

          <div className="palette-bar">
            <span className="palette-bar-label" id="sidebar-palette-label">Palette</span>
            <div className="palette-swatches" role="group" aria-labelledby="sidebar-palette-label">
              {PALETTE_OPTIONS.map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  className="palette-swatch"
                  data-preview-palette={opt.id}
                  aria-pressed={palette === opt.id}
                  aria-label={`${opt.name} theme (${opt.desc})`}
                  title={opt.name}
                  onClick={() => setPalette(opt.id)}
                >
                  <span className="palette-swatch-dot" aria-hidden="true" />
                </button>
              ))}
            </div>
          </div>

          <div className="theme-switch" role="group" aria-label="Color mode">
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "system"}
              aria-label={`Follow system theme (currently ${systemDark ? "dark" : "light"})`}
              title={`System (${systemDark ? "dark" : "light"})`}
              onClick={() => setTheme("system")}
            >
              <IconMonitor className="icon-sm" />
              <span>Auto</span>
            </button>
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "light"}
              aria-label="Light theme"
              onClick={() => setTheme("light")}
            >
              <IconSun className="icon-sm" />
              <span>Light</span>
            </button>
            <button
              type="button"
              className="theme-opt"
              aria-pressed={theme === "dark"}
              aria-label="Dark theme"
              onClick={() => setTheme("dark")}
            >
              <IconMoon className="icon-sm" />
              <span>Dark</span>
            </button>
          </div>
        </div>
      </aside>

      <main id="main-content" ref={mainRef} tabIndex={-1} className="main">
        <div className="main-inner">
          {error ? (
            <div className="banner banner--error" role="alert">
              <div className="banner-body">
                <IconAlertCircle />
                <span>{error}</span>
              </div>
              <div className="banner-actions">
                {!status ? (
                  <button type="button" className="btn btn-sm" onClick={() => void loadAll(true)}>
                    Retry
                  </button>
                ) : null}
                <button
                  type="button"
                  className="btn btn-icon"
                  aria-label="Dismiss error"
                  onClick={() => setError("")}
                >
                  <IconX className="icon-sm" />
                </button>
              </div>
            </div>
          ) : null}

          <div role="status" aria-live="polite" aria-atomic="true">
            {notice ? (
              <div className={`banner banner--${notice.tone}`}>
                <div className="banner-body">
                  {notice.tone === "success" ? (
                    <IconCheck />
                  ) : notice.tone === "warn" ? (
                    <IconWarning />
                  ) : (
                    <IconInfo />
                  )}
                  <span>{notice.text}</span>
                </div>
                <button
                  type="button"
                  className="btn btn-icon"
                  aria-label="Dismiss notice"
                  onClick={() => setNotice(null)}
                >
                  <IconX className="icon-sm" />
                </button>
              </div>
            ) : null}
          </div>

          {dirtyTabs && cfg ? (
            <div className="banner banner--warn" role="status">
              <div className="banner-body">
                <IconWarning />
                <span>You have unsaved configuration changes.</span>
              </div>
              <div className="banner-actions">
                <button type="button" className="btn btn-sm" onClick={discardChanges} disabled={saving}>
                  Discard
                </button>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={saving}
                  onClick={() => void saveConfig(cfg)}
                >
                  {saving ? "Saving..." : "Save changes"}
                </button>
              </div>
            </div>
          ) : null}

          {initialLoading ? (
            <div className="skeleton-stack" aria-busy="true" aria-label="Loading agent status">
              <div className="skeleton skeleton-hero" />
              <div className="skeleton-kpis">
                <div className="skeleton skeleton-kpi" />
                <div className="skeleton skeleton-kpi" />
                <div className="skeleton skeleton-kpi" />
                <div className="skeleton skeleton-kpi" />
              </div>
              <div className="skeleton skeleton-card" />
            </div>
          ) : null}

          {!initialLoading && !status && bridgeMissing ? (
            <section className="card empty-state" aria-label="Desktop bridge unavailable">
              <span className="empty-icon"><IconAlertCircle className="icon-lg" /></span>
              <p className="empty-title">Desktop bridge unavailable</p>
              <p className="empty-desc">
                This UI communicates with your local <code className="inline-code">graft-agent</code> over an isolated Electron IPC bridge. Open it via the desktop app or use the CLI directly.
              </p>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll(true)}>
                <IconRefresh className="icon-sm" />
                Retry connection
              </button>
            </section>
          ) : null}

          {/* ── OVERVIEW ──────────────────────────────────────────── */}
          {!initialLoading && tab === "overview" && status && cfg ? (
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
                  <button
                    type="button"
                    className="btn"
                    disabled={refreshing}
                    onClick={() => void loadAll(false)}
                  >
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
                    <span className="badge">{status.os}/{status.arch}</span>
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
                      onClick={() => void handleCopy("agent ID", status.agent_id)}
                    >
                      {copiedKey === "agent ID" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
                      Copy ID
                    </button>
                  </div>
                ) : null}
              </section>

              <div className="kpi-grid">
                <button type="button" className="kpi-card" onClick={() => { setActivityView("operations"); switchTab("activity"); }}>
                  <span className="kpi-label"><IconActivity className="icon-sm" /> Operations</span>
                  <span className="kpi-value">{status.operations_count ?? 0}</span>
                  <span className="kpi-sub">View history <IconArrowRight className="icon-sm" /></span>
                </button>
                <button type="button" className="kpi-card" onClick={() => { setActivityView("logs"); switchTab("activity"); }}>
                  <span className="kpi-label"><IconTerminal className="icon-sm" /> Log Lines</span>
                  <span className="kpi-value">{status.logs_count ?? 0}</span>
                  <span className="kpi-sub">Inspect logs <IconArrowRight className="icon-sm" /></span>
                </button>
                <button type="button" className="kpi-card" onClick={() => switchTab("directories")}>
                  <span className="kpi-label"><IconFolder className="icon-sm" /> Projects</span>
                  <span className="kpi-value">{cfg.projects?.length ?? 0}</span>
                  <span className="kpi-sub">{(cfg.allowed_roots?.length ?? 0)} root cap(s) <IconArrowRight className="icon-sm" /></span>
                </button>
                <button type="button" className="kpi-card" onClick={() => switchTab("git")}>
                  <span className="kpi-label"><IconKey className="icon-sm" /> Git Accounts</span>
                  <span className="kpi-value">{status.git_accounts_count}</span>
                  <span className="kpi-sub">AES-256-GCM <IconArrowRight className="icon-sm" /></span>
                </button>
              </div>

              <form
                className="card"
                aria-labelledby="connection-heading"
                noValidate
                onSubmit={(e) => {
                  e.preventDefault();
                  void saveConfig(cfg, "Connection settings saved locally.");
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
                      <label htmlFor="cfg-agent-name" className="field-label">Agent Name</label>
                      <input
                        id="cfg-agent-name"
                        name="agent_name"
                        type="text"
                        value={cfg.agent_name}
                        placeholder="workstation-dev"
                        aria-describedby="hint-agent-name"
                        onChange={(e) => setCfg({ ...cfg, agent_name: e.target.value })}
                      />
                      <p id="hint-agent-name" className="field-hint">Display label shown in graft-console.</p>
                    </div>
                    <div className="field">
                      <label htmlFor="cfg-console-url" className="field-label">Server URL (graft-console)</label>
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
                          clearCfgError("console_url");
                          setCfg({ ...cfg, console_url: e.target.value });
                        }}
                      />
                      {cfgErrors.console_url ? (
                        <p id="err-console-url" className="field-error">{cfgErrors.console_url}</p>
                      ) : (
                        <p id="hint-console-url" className="field-hint">Outbound HTTPS endpoint for pairing and MCP routing.</p>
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
                      onClick={() => void handleCopy("config path", status.config_path)}
                    >
                      {copiedKey === "config path" ? <IconCheck className="icon-sm" /> : <IconCopy className="icon-sm" />}
                      Copy
                    </button>
                  </div>
                  {status.logs_dir ? (
                    <div className="path-row">
                      <div className="path-meta">
                        <span className="kv-label">Logs directory (operations.jsonl, agent.log)</span>
                        <code className="path-code">{status.logs_dir}</code>
                      </div>
                      <button
                        type="button"
                        className="btn btn-sm"
                        aria-label="Copy logs directory path"
                        onClick={() => void handleCopy("logs path", status.logs_dir!)}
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
                      onClick={() => setTheme("system")}
                    >
                      <IconMonitor className="icon-sm" />
                      <span>Auto</span>
                    </button>
                    <button
                      type="button"
                      className="theme-opt"
                      aria-pressed={theme === "light"}
                      aria-label="Light mode"
                      onClick={() => setTheme("light")}
                    >
                      <IconSun className="icon-sm" />
                      <span>Light</span>
                    </button>
                    <button
                      type="button"
                      className="theme-opt"
                      aria-pressed={theme === "dark"}
                      aria-label="Dark mode"
                      onClick={() => setTheme("dark")}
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
                          onClick={() => setPalette(opt.id)}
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
          ) : null}

          {/* ── ACTIVITY & LOGS ───────────────────────────────────── */}
          {!initialLoading && tab === "activity" ? (
            <div className="view-enter skeleton-stack">
              <header className="page-header">
                <div className="page-header-copy">
                  <h1>Activity &amp; Logs</h1>
                  <p className="page-desc">
                    Redacted locally before hitting disk. CLI equivalents:{" "}
                    <code className="inline-code">graft-agent history</code> and{" "}
                    <code className="inline-code">graft-agent logs</code>.
                  </p>
                </div>
                <div className="page-actions">
                  <label className="check-control" htmlFor="opt-autorefresh">
                    <input
                      id="opt-autorefresh"
                      type="checkbox"
                      checked={autoRefresh}
                      onChange={(e) => setAutoRefresh(e.target.checked)}
                    />
                    <span>Auto-refresh (3s)</span>
                  </label>
                  <button
                    type="button"
                    className="btn"
                    disabled={loadingActivity}
                    onClick={() => void loadActivity()}
                  >
                    <IconRefresh className="icon-sm" />
                    Refresh
                  </button>
                </div>
              </header>

              <div className="card">
                <div className="tablist" role="tablist" aria-label="Activity views">
                  <button
                    ref={(el) => { activityTabRefs.current[0] = el; }}
                    id="act-tab-ops"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "operations"}
                    tabIndex={activityView === "operations" ? 0 : -1}
                    onClick={() => setActivityView("operations")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 0)}
                  >
                    <IconActivity className="icon-sm" />
                    <span>Operations</span>
                    <span className="nav-count">{opsTotal}</span>
                  </button>
                  <button
                    ref={(el) => { activityTabRefs.current[1] = el; }}
                    id="act-tab-sessions"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "sessions"}
                    tabIndex={activityView === "sessions" ? 0 : -1}
                    onClick={() => setActivityView("sessions")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 1)}
                  >
                    <span>Sessions</span>
                    <span className="nav-count">{sessionsTotal}</span>
                  </button>
                  <button
                    ref={(el) => { activityTabRefs.current[2] = el; }}
                    id="act-tab-commands"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "commands"}
                    tabIndex={activityView === "commands" ? 0 : -1}
                    onClick={() => setActivityView("commands")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 2)}
                  >
                    <span>Commands</span>
                    <span className="nav-count">{commandsTotal}</span>
                  </button>
                  <button
                    ref={(el) => { activityTabRefs.current[3] = el; }}
                    id="act-tab-files"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "files"}
                    tabIndex={activityView === "files" ? 0 : -1}
                    onClick={() => setActivityView("files")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 3)}
                  >
                    <span>Files</span>
                    <span className="nav-count">{filesTotal}</span>
                  </button>
                  <button
                    ref={(el) => { activityTabRefs.current[4] = el; }}
                    id="act-tab-prs"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "prs"}
                    tabIndex={activityView === "prs" ? 0 : -1}
                    onClick={() => setActivityView("prs")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 4)}
                  >
                    <span>PRs</span>
                    <span className="nav-count">{prsTotal}</span>
                  </button>
                  <button
                    ref={(el) => { activityTabRefs.current[5] = el; }}
                    id="act-tab-logs"
                    type="button"
                    role="tab"
                    className="tab-btn"
                    aria-selected={activityView === "logs"}
                    tabIndex={activityView === "logs" ? 0 : -1}
                    onClick={() => setActivityView("logs")}
                    onKeyDown={(e) => handleActivityTabKeyDown(e, 5)}
                  >
                    <IconTerminal className="icon-sm" />
                    <span>Agent Logs</span>
                    <span className="nav-count">{logsTotal}</span>
                  </button>
                </div>

                {/* Operations Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-ops"
                  className="tab-panel"
                  hidden={activityView !== "operations"}
                >
                  <search aria-label="Filter operations">
                    <div className="filter-bar">
                      <div className="search-wrap">
                        <label htmlFor="ops-query" className="visually-hidden">
                          Filter operations by tool, session, call ID, repo, or argv
                        </label>
                        <IconSearch className="icon-sm search-icon" />
                        <input
                          id="ops-query"
                          type="search"
                          placeholder="Filter tool, session, call_id, repo, argv..."
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={opsQuery}
                          onChange={(e) => setOpsQuery(e.target.value)}
                        />
                      </div>
                      <label htmlFor="ops-status" className="visually-hidden">Status filter</label>
                      <select
                        id="ops-status"
                        className="filter-select"
                        value={opsStatus}
                        onChange={(e) => setOpsStatus(e.target.value)}
                      >
                        <option value="">All statuses</option>
                        <option value="ok">ok</option>
                        <option value="completed">completed</option>
                        <option value="error">error</option>
                        <option value="killed">killed</option>
                      </select>
                      {hasOpsFilter ? (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => { setOpsQuery(""); setOpsStatus(""); }}
                        >
                          Reset
                        </button>
                      ) : null}
                      {confirmClearOps ? (
                        <div className="row">
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-solid"
                            disabled={clearingOps}
                            onClick={() => void clearOperations()}
                          >
                            {clearingOps ? "Clearing..." : "Confirm Clear"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={clearingOps}
                            onClick={() => setConfirmClearOps(false)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          disabled={opsTotal === 0}
                          onClick={() => setConfirmClearOps(true)}
                        >
                          <IconTrash className="icon-sm" />
                          Clear
                        </button>
                      )}
                    </div>
                  </search>

                  <div className="file-meta-bar">
                    <span>
                      {opsPath ? (
                        <>Source: <code className="inline-code">{opsPath}</code></>
                      ) : (
                        "Local operations.jsonl"
                      )}
                    </span>
                    <span className="tabular">
                      Showing {operations.length} of {opsTotal}
                      {lastActivityAt ? ` · Updated ${formatClock(lastActivityAt)}` : ""}
                    </span>
                  </div>

                  {operations.length === 0 ? (
                    <div className="empty-state">
                      <span className="empty-icon"><IconActivity className="icon-lg" /></span>
                      <p className="empty-title">
                        {hasOpsFilter ? "No matching operations" : "No operations recorded yet"}
                      </p>
                      <p className="empty-desc">
                        {hasOpsFilter
                          ? "Try broadening your search query or clearing the status filter."
                          : "Tool calls, pairing events, and config updates appear here automatically."}
                      </p>
                      {hasOpsFilter ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => { setOpsQuery(""); setOpsStatus(""); }}
                        >
                          Clear filters
                        </button>
                      ) : null}
                    </div>
                  ) : (
                    <div>
                      {operations.map((op) => {
                        const expanded = expandedOpId === op.id;
                        const detailId = `op-detail-${op.id}`;
                        const title = op.tool ? `${op.event}: ${op.tool}` : op.event;
                        const tone = op.is_error ? "danger" : statusTone(op.status);
                        const dur = formatDuration(op.duration_ms);
                        const hasDetails = Boolean(
                          op.argv_preview ||
                            op.args_preview ||
                            op.result_preview ||
                            (op.accessed_paths && op.accessed_paths.length > 0) ||
                            op.session_id ||
                            op.action ||
                            op.sandbox_tier,
                        );
                        return (
                          <div className="op-row" key={op.id}>
                            <div className="op-summary">
                              <div className="flat-row-main">
                                <div className="op-head">
                                  <span className={`badge badge--${tone}`}>
                                    {tone === "ok" ? <IconCheck className="icon-sm" /> : tone === "danger" ? <IconAlertCircle className="icon-sm" /> : null}
                                    {op.status}
                                  </span>
                                  <span className="op-title">{title}</span>
                                  {dur ? <span className="muted mono tabular">{dur}</span> : null}
                                  {op.risk_tier ? <span className="badge">Tier {op.risk_tier}</span> : null}
                                  {typeof op.exit_code === "number" ? (
                                    <span className={`badge ${op.exit_code === 0 ? "" : "badge--danger"}`}>
                                      exit {op.exit_code}
                                    </span>
                                  ) : null}
                                </div>
                                <div className="op-meta">
                                  <span>{formatTS(op.timestamp)}</span>
                                  {op.repo ? <span>· {op.repo}</span> : null}
                                  {op.workspace_id ? <span>· ws={op.workspace_id}</span> : null}
                                  {op.call_id ? <span>· {op.call_id}</span> : null}
                                  {op.error_code ? <span>· {op.error_code}</span> : null}
                                </div>
                              </div>
                              {hasDetails ? (
                                <button
                                  type="button"
                                  className="btn btn-sm btn-ghost"
                                  aria-expanded={expanded}
                                  aria-controls={detailId}
                                  aria-label={`${expanded ? "Hide" : "Show"} details for ${title}`}
                                  onClick={() => setExpandedOpId(expanded ? null : op.id)}
                                >
                                  <IconChevron className={`icon-sm op-chevron ${expanded ? "op-chevron--open" : ""}`} />
                                  {expanded ? "Hide" : "Details"}
                                </button>
                              ) : null}
                            </div>
                            {hasDetails && expanded ? (
                              <div id={detailId} className="op-details">
                                {op.argv_preview ? (
                                  <div>
                                    <div className="op-detail-label">Command (argv)</div>
                                    <pre className="code-block">{op.argv_preview}</pre>
                                  </div>
                                ) : null}
                                {op.args_preview ? (
                                  <div>
                                    <div className="op-detail-label">Arguments (redacted)</div>
                                    <pre className="code-block">{formatJSONPreview(op.args_preview)}</pre>
                                  </div>
                                ) : null}
                                {op.result_preview ? (
                                  <div>
                                    <div className="op-detail-label">Result Preview (redacted)</div>
                                    <pre className="code-block">{op.result_preview}</pre>
                                  </div>
                                ) : null}
                                {op.accessed_paths && op.accessed_paths.length > 0 ? (
                                  <div>
                                    <div className="op-detail-label">Accessed Paths</div>
                                    <div className="chip-list">
                                      {op.accessed_paths.map((p) => (
                                        <span key={p} className="chip">{p}</span>
                                      ))}
                                    </div>
                                  </div>
                                ) : null}
                                {op.session_id || op.action || op.sandbox_tier ? (
                                  <div className="row">
                                    {op.session_id ? <span className="muted">session: <code className="inline-code">{op.session_id}</code></span> : null}
                                    {op.action ? <span className="muted">action: <code className="inline-code">{op.action}</code></span> : null}
                                    {op.sandbox_tier ? <span className="muted">sandbox: <code className="inline-code">{op.sandbox_tier}</code></span> : null}
                                  </div>
                                ) : null}
                              </div>
                            ) : null}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Logs Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-logs"
                  className="tab-panel"
                  hidden={activityView !== "logs"}
                >
                  <search aria-label="Filter agent logs">
                    <div className="filter-bar">
                      <div className="search-wrap">
                        <label htmlFor="log-query" className="visually-hidden">
                          Search log message or attributes
                        </label>
                        <IconSearch className="icon-sm search-icon" />
                        <input
                          id="log-query"
                          type="search"
                          placeholder="Search log message or attributes..."
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={logQuery}
                          onChange={(e) => setLogQuery(e.target.value)}
                        />
                      </div>
                      <label htmlFor="log-level" className="visually-hidden">Log level filter</label>
                      <select
                        id="log-level"
                        className="filter-select"
                        value={logLevel}
                        onChange={(e) => setLogLevel(e.target.value)}
                      >
                        <option value="">All levels</option>
                        <option value="debug">debug+</option>
                        <option value="info">info+</option>
                        <option value="warn">warn+</option>
                        <option value="error">error</option>
                      </select>
                      {hasLogsFilter ? (
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          onClick={() => { setLogQuery(""); setLogLevel(""); }}
                        >
                          Reset
                        </button>
                      ) : null}
                      {confirmClearLogs ? (
                        <div className="row">
                          <button
                            type="button"
                            className="btn btn-sm btn-danger-solid"
                            disabled={clearingLogs}
                            onClick={() => void clearLogs()}
                          >
                            {clearingLogs ? "Clearing..." : "Confirm Clear"}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={clearingLogs}
                            onClick={() => setConfirmClearLogs(false)}
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          disabled={logsTotal === 0}
                          onClick={() => setConfirmClearLogs(true)}
                        >
                          <IconTrash className="icon-sm" />
                          Clear
                        </button>
                      )}
                    </div>
                  </search>

                  <div className="file-meta-bar">
                    <span>
                      {logsPath ? (
                        <>Source: <code className="inline-code">{logsPath}</code></>
                      ) : (
                        "Local agent.log"
                      )}
                    </span>
                    <span className="tabular">
                      Showing {logs.length} of {logsTotal}
                      {lastActivityAt ? ` · Updated ${formatClock(lastActivityAt)}` : ""}
                    </span>
                  </div>

                  {logs.length === 0 ? (
                    <div className="empty-state">
                      <span className="empty-icon"><IconTerminal className="icon-lg" /></span>
                      <p className="empty-title">
                        {hasLogsFilter ? "No matching log entries" : "No log entries yet"}
                      </p>
                      <p className="empty-desc">
                        {hasLogsFilter
                          ? "Try selecting a lower log level or clearing your search query."
                          : "Structured runtime logs from graft-agent will stream here."}
                      </p>
                      {hasLogsFilter ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => { setLogQuery(""); setLogLevel(""); }}
                        >
                          Clear filters
                        </button>
                      ) : null}
                    </div>
                  ) : (
                    <div className="log-viewer" role="log" aria-label="Agent structured logs">
                      {logs.map((entry, idx) => {
                        const tone = levelTone(entry.level);
                        return (
                          <div className="log-row" key={`${entry.time}-${idx}`}>
                            <span className="log-ts">{formatTS(entry.time)}</span>
                            <span className={`badge badge--level badge--${tone}`}>{entry.level.toUpperCase()}</span>
                            <div className="log-content">
                              <span className="log-msg">{entry.msg}</span>
                              {entry.attrs && Object.keys(entry.attrs).length > 0 ? (
                                <code className="log-attrs">{JSON.stringify(entry.attrs)}</code>
                              ) : null}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Sessions Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-sessions"
                  className="tab-panel"
                  hidden={activityView !== "sessions"}
                >
                  {sessions.length === 0 ? (
                    <div className="empty-state">
                      <p>No SQLite session records yet.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Session</th>
                            <th>Workspace</th>
                            <th>Repo</th>
                            <th>Status</th>
                            <th>Counts</th>
                            <th>Last Active</th>
                          </tr>
                        </thead>
                        <tbody>
                          {sessions.map((s) => (
                            <tr key={s.session_id}>
                              <td className="mono">{s.session_id}</td>
                              <td className="mono">{s.workspace_id || "—"}</td>
                              <td>{s.repo || "—"}</td>
                              <td><span className={`badge badge--${statusTone(s.status)}`}>{s.status}</span></td>
                              <td className="mono">{s.op_count} ops / {s.cmd_count} cmd / {s.file_count} files / {s.pr_count} PRs</td>
                              <td className="mono">{formatTS(s.last_active_at)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Commands Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-commands"
                  className="tab-panel"
                  hidden={activityView !== "commands"}
                >
                  {commands.length === 0 ? (
                    <div className="empty-state">
                      <p>No command runs recorded yet.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Finished</th>
                            <th>Runner</th>
                            <th>Workspace</th>
                            <th>Command</th>
                            <th>Status</th>
                            <th>Exit</th>
                          </tr>
                        </thead>
                        <tbody>
                          {commands.map((c) => (
                            <tr key={c.id}>
                              <td className="mono">{formatTS(c.finished_at)}</td>
                              <td>{c.runner || "local"}</td>
                              <td className="mono">{c.workspace_id || "—"}</td>
                              <td className="mono">{c.argv_preview || "—"}</td>
                              <td><span className={`badge badge--${statusTone(c.status)}`}>{c.status}</span></td>
                              <td className="mono">{c.exit_code ?? 0}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* File Accesses Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-files"
                  className="tab-panel"
                  hidden={activityView !== "files"}
                >
                  {fileAccesses.length === 0 ? (
                    <div className="empty-state">
                      <p>No file access records yet.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Time</th>
                            <th>Kind</th>
                            <th>Workspace</th>
                            <th>Path</th>
                          </tr>
                        </thead>
                        <tbody>
                          {fileAccesses.map((f) => (
                            <tr key={f.id}>
                              <td className="mono">{formatTS(f.created_at)}</td>
                              <td>{f.access_kind}</td>
                              <td className="mono">{f.workspace_id || "—"}</td>
                              <td className="mono">{f.path}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>

                {/* Pull Requests Panel */}
                <div
                  role="tabpanel"
                  aria-labelledby="act-tab-prs"
                  className="tab-panel"
                  hidden={activityView !== "prs"}
                >
                  {pullRequests.length === 0 ? (
                    <div className="empty-state">
                      <p>No pull request records yet.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Updated</th>
                            <th>Repo</th>
                            <th>PR</th>
                            <th>Title</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {pullRequests.map((p) => (
                            <tr key={p.id}>
                              <td className="mono">{formatTS(p.updated_at)}</td>
                              <td>{p.repo || "—"}</td>
                              <td className="mono">{p.pr_number ? `#${p.pr_number}` : "—"}</td>
                              <td>{p.title || "—"}</td>
                              <td><span className={`badge badge--${statusTone(p.status)}`}>{p.status}</span></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </div>
            </div>
          ) : null}

          {/* ── RESOURCES & LOGGING ───────────────────────────────── */}
          {!initialLoading && tab === "resources" && cfg ? (
            <form
              className="view-enter skeleton-stack"
              noValidate
              onSubmit={(e) => {
                e.preventDefault();
                void saveConfig(cfg, "Resource and logging settings saved locally.");
              }}
            >
              <header className="page-header">
                <div className="page-header-copy">
                  <h1>Resources &amp; Logging</h1>
                  <p className="page-desc">
                    Hard limits enforced locally by graft-agent; graft-console can never escalate beyond these ceilings.
                  </p>
                </div>
                <div className="page-actions">
                  {isDirty ? (
                    <button type="button" className="btn" onClick={discardChanges} disabled={saving}>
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
                            onChange={() => setCfg({ ...cfg, max_mode: opt.value })}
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
                            clearCfgError("max_memory_mb");
                            setCfg({ ...cfg, resources: { ...cfg.resources, max_memory_mb: Number(e.target.value) } });
                          }}
                        />
                        <span className="input-unit" aria-hidden="true">MB</span>
                      </div>
                      {cfgErrors.max_memory_mb ? (
                        <p id="err-mem" className="field-error">{cfgErrors.max_memory_mb}</p>
                      ) : (
                        <p id="hint-mem" className="field-hint">Range: 128–1,048,576 MB (default 2,048).</p>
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
                            clearCfgError("tmpfs_mb");
                            setCfg({ ...cfg, resources: { ...cfg.resources, tmpfs_mb: Number(e.target.value) } });
                          }}
                        />
                        <span className="input-unit" aria-hidden="true">MB</span>
                      </div>
                      {cfgErrors.tmpfs_mb ? (
                        <p id="err-tmpfs" className="field-error">{cfgErrors.tmpfs_mb}</p>
                      ) : (
                        <p id="hint-tmpfs" className="field-hint">Set 0 for auto sizing (max 65,536 MB).</p>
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
                            clearCfgError("max_disk_gb");
                            setCfg({ ...cfg, resources: { ...cfg.resources, max_disk_gb: Number(e.target.value) } });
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
                          clearCfgError("max_exec_concurrency");
                          setCfg({ ...cfg, max_exec_concurrency: Number(e.target.value) });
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
                            clearCfgError("command_timeout_seconds");
                            setCfg({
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

              <section className="card" aria-labelledby="res-log-heading">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2 id="res-log-heading">Local Logging &amp; Retention</h2>
                    <p className="muted">Controls rotation and redaction detail for operations.jsonl and agent.log.</p>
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
                          setCfg({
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
                          setCfg({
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
                          max={365}
                          value={logging.retention_days}
                          aria-invalid={cfgErrors.retention_days ? "true" : undefined}
                          aria-describedby={cfgErrors.retention_days ? "err-retention" : "hint-retention"}
                          onChange={(e) => {
                            clearCfgError("retention_days");
                            setCfg({ ...cfg, logging: { ...logging, retention_days: Number(e.target.value) } });
                          }}
                        />
                        <span className="input-unit" aria-hidden="true">days</span>
                      </div>
                      {cfgErrors.retention_days ? (
                        <p id="err-retention" className="field-error">{cfgErrors.retention_days}</p>
                      ) : (
                        <p id="hint-retention" className="field-hint">Range: 1–365 days.</p>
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
                            clearCfgError("max_file_mb");
                            setCfg({ ...cfg, logging: { ...logging, max_file_mb: Number(e.target.value) } });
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
          ) : null}

          {/* ── DIRECTORY ACCESS ──────────────────────────────────── */}
          {!initialLoading && tab === "directories" && cfg ? (
            <div className="view-enter skeleton-stack">
              <header className="page-header">
                <div className="page-header-copy">
                  <h1>Directory Access</h1>
                  <p className="page-desc">
                    Limit which local folders may be mounted and choose whether AI sessions edit an isolated clone or your live checkout.
                  </p>
                </div>
                <div className="page-actions">
                  {isDirty ? (
                    <button type="button" className="btn" onClick={discardChanges} disabled={saving}>
                      Discard
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={saving}
                    onClick={() => void saveConfig(cfg, "Directory settings saved locally.")}
                  >
                    {saving ? "Saving..." : "Save Directories"}
                  </button>
                </div>
              </header>

              <section className="card" aria-labelledby="roots-heading">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2 id="roots-heading">Allowed Root Directories</h2>
                    <p className="muted">When non-empty, mounting projects outside these root folders is blocked locally.</p>
                  </div>
                  <button type="button" className="btn btn-sm" onClick={() => void addAllowedRoot()}>
                    <IconPlus className="icon-sm" />
                    Add Root
                  </button>
                </div>
                {(cfg.allowed_roots ?? []).length === 0 ? (
                  <div className="empty-state">
                    <span className="empty-icon"><IconShield className="icon-lg" /></span>
                    <p className="empty-title">No root restriction configured</p>
                    <p className="empty-desc">
                      Add one or more parent directories (e.g. your workspace folder) to enforce a strict mount ceiling.
                    </p>
                  </div>
                ) : (
                  <ul className="flat-list">
                    {(cfg.allowed_roots ?? []).map((root) => (
                      <li className="flat-row" key={root}>
                        <div className="flat-row-main">
                          <code className="path-code">{root}</code>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger-ghost"
                          aria-label={`Remove allowed root ${root}`}
                          onClick={() =>
                            setCfg({ ...cfg, allowed_roots: (cfg.allowed_roots ?? []).filter((r) => r !== root) })
                          }
                        >
                          <IconTrash className="icon-sm" />
                          Remove
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="card" aria-labelledby="projects-heading">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2 id="projects-heading">Mounted Projects</h2>
                    <p className="muted">
                      Default <code className="inline-code">clone</code> isolates AI edits from your live working directory.
                    </p>
                  </div>
                  <button type="button" className="btn btn-sm" onClick={() => void addProject()}>
                    <IconPlus className="icon-sm" />
                    Mount Project
                  </button>
                </div>
                {(cfg.projects ?? []).length === 0 ? (
                  <div className="empty-state">
                    <span className="empty-icon"><IconFolder className="icon-lg" /></span>
                    <p className="empty-title">No projects mounted yet</p>
                    <p className="empty-desc">
                      Choose a local repository directory to expose it to remote sessions strictly by alias.
                    </p>
                  </div>
                ) : (
                  <ul className="flat-list">
                    {(cfg.projects ?? []).map((proj, idx) => {
                      const strategy = proj.checkout_strategy ?? "clone";
                      return (
                        <li className="flat-row" key={`${proj.alias}-${idx}`}>
                          <div className="flat-row-main">
                            <div className="row">
                              <strong>{proj.alias}</strong>
                              <span className={`badge ${strategy === "direct" ? "badge--warn" : "badge--ok"}`}>
                                {strategy === "direct" ? <IconWarning className="icon-sm" /> : <IconShield className="icon-sm" />}
                                {strategy}
                              </span>
                            </div>
                            <code className="path-code">{proj.path}</code>
                          </div>
                          <div className="project-controls">
                            <label htmlFor={`proj-mode-${idx}`} className="visually-hidden">
                              Default mode for {proj.alias}
                            </label>
                            <select
                              id={`proj-mode-${idx}`}
                              className="project-select"
                              value={proj.default_mode}
                              onChange={(e) =>
                                updateProject(idx, { default_mode: e.target.value as ProjectConfig["default_mode"] })
                              }
                            >
                              <option value="read">read</option>
                              <option value="write">write</option>
                              <option value="exec">exec</option>
                            </select>
                            <label htmlFor={`proj-strat-${idx}`} className="visually-hidden">
                              Checkout strategy for {proj.alias}
                            </label>
                            <select
                              id={`proj-strat-${idx}`}
                              className="project-select"
                              value={strategy}
                              onChange={(e) =>
                                updateProject(idx, {
                                  checkout_strategy: e.target.value as ProjectConfig["checkout_strategy"],
                                })
                              }
                            >
                              <option value="clone">clone (isolated)</option>
                              <option value="direct">direct (live)</option>
                            </select>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger-ghost"
                              aria-label={`Remove project ${proj.alias}`}
                              onClick={() =>
                                setCfg({ ...cfg, projects: (cfg.projects ?? []).filter((_, i) => i !== idx) })
                              }
                            >
                              <IconTrash className="icon-sm" />
                              Remove
                            </button>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
            </div>
          ) : null}

          {/* ── GITHUB / GITLAB ───────────────────────────────────── */}
          {!initialLoading && tab === "git" ? (
            <div className="view-enter skeleton-stack">
              <header className="page-header">
                <div className="page-header-copy">
                  <h1>GitHub / GitLab Credentials</h1>
                  <p className="page-desc">
                    Tokens are encrypted locally with AES-256-GCM in <code className="inline-code">git-hosts.enc</code>{" "}
                    and never sent to graft-server.
                  </p>
                </div>
                <span className="badge badge--ok">
                  <IconLock className="icon-sm" />
                  Device-only vault
                </span>
              </header>

              <form className="card" aria-labelledby="git-add-heading" noValidate onSubmit={(e) => void addGitAccount(e)}>
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2 id="git-add-heading">Add Host Credential</h2>
                    <p className="muted">Supports GitHub.com, GitHub Enterprise, GitLab.com, and self-hosted GitLab.</p>
                  </div>
                </div>
                <div className="card-body">
                  <div className="grid-2">
                    <div className="field">
                      <label htmlFor="git-provider" className="field-label">Provider</label>
                      <select
                        id="git-provider"
                        value={newProvider}
                        onChange={(e) => {
                          const p = e.target.value as "github" | "gitlab";
                          setNewProvider(p);
                          setNewHost(p === "gitlab" ? "https://gitlab.com" : "https://github.com");
                          setGitErrors((prev) => { const n = { ...prev }; delete n.host; return n; });
                        }}
                      >
                        <option value="github">GitHub / Enterprise</option>
                        <option value="gitlab">GitLab / Self-Hosted</option>
                      </select>
                    </div>

                    <div className="field">
                      <label htmlFor="git-host" className="field-label">Host URL</label>
                      <input
                        ref={hostInputRef}
                        id="git-host"
                        name="host"
                        type="url"
                        required
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        value={newHost}
                        aria-invalid={gitErrors.host ? "true" : undefined}
                        aria-describedby={gitErrors.host ? "err-git-host" : undefined}
                        onChange={(e) => {
                          setGitErrors((prev) => { const n = { ...prev }; delete n.host; return n; });
                          setNewHost(e.target.value);
                        }}
                      />
                      {gitErrors.host ? <p id="err-git-host" className="field-error">{gitErrors.host}</p> : null}
                    </div>

                    <div className="field">
                      <label htmlFor="git-label" className="field-label">Label (optional)</label>
                      <input
                        id="git-label"
                        name="label"
                        type="text"
                        placeholder={newProvider === "gitlab" ? "Work GitLab" : "Work GitHub"}
                        value={newLabel}
                        onChange={(e) => setNewLabel(e.target.value)}
                      />
                    </div>

                    <div className="field">
                      <label htmlFor="git-token" className="field-label">
                        Personal Access Token <span aria-hidden="true">*</span>
                      </label>
                      <div className="password-wrap">
                        <input
                          ref={tokenInputRef}
                          id="git-token"
                          name="token"
                          type={showToken ? "text" : "password"}
                          required
                          autoComplete="new-password"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          value={newToken}
                          aria-invalid={gitErrors.token ? "true" : undefined}
                          aria-describedby={gitErrors.token ? "err-git-token" : "hint-git-token"}
                          onChange={(e) => {
                            setGitErrors((prev) => { const n = { ...prev }; delete n.token; return n; });
                            setNewToken(e.target.value);
                          }}
                        />
                        <button
                          type="button"
                          className="password-toggle"
                          aria-pressed={showToken}
                          aria-label={showToken ? "Hide token" : "Show token"}
                          onClick={() => setShowToken((v) => !v)}
                        >
                          {showToken ? <IconEyeOff className="icon-sm" /> : <IconEye className="icon-sm" />}
                        </button>
                      </div>
                      {gitErrors.token ? (
                        <p id="err-git-token" className="field-error">{gitErrors.token}</p>
                      ) : (
                        <p id="hint-git-token" className="field-hint">Stored encrypted on disk; only a masked hint is shown afterward.</p>
                      )}
                    </div>
                  </div>

                  <div className="field">
                    <label htmlFor="git-allowlist" className="field-label">Repository Allowlist (optional)</label>
                    <input
                      id="git-allowlist"
                      name="allowlist"
                      type="text"
                      placeholder="org/repo, org/*"
                      autoCorrect="off"
                      autoCapitalize="none"
                      spellCheck={false}
                      value={newAllowlist}
                      aria-describedby="hint-git-allowlist"
                      onChange={(e) => setNewAllowlist(e.target.value)}
                    />
                    <p id="hint-git-allowlist" className="field-hint">Comma-separated repository patterns restricting token scope.</p>
                  </div>
                </div>
                <div className="card-footer">
                  <span className="muted">Encrypted immediately before saving to disk.</span>
                  <button type="submit" className="btn btn-primary" disabled={addingGit}>
                    <IconLock className="icon-sm" />
                    {addingGit ? "Encrypting..." : "Save Encrypted Token"}
                  </button>
                </div>
              </form>

              <section className="card" aria-labelledby="git-list-heading">
                <div className="card-header">
                  <div className="card-header-copy">
                    <h2 id="git-list-heading">Configured Accounts ({accounts.length})</h2>
                    <p className="muted">Verify tokens against the configured host or revoke them from the local vault.</p>
                  </div>
                </div>
                {accounts.length === 0 ? (
                  <div className="empty-state">
                    <span className="empty-icon"><IconKey className="icon-lg" /></span>
                    <p className="empty-title">No Git credentials stored yet</p>
                    <p className="empty-desc">
                      Add a GitHub or GitLab personal access token above to enable local cloning and PR operations.
                    </p>
                  </div>
                ) : (
                  <ul className="flat-list">
                    {accounts.map((acc) => {
                      const tone = statusTone(acc.status);
                      const isBusy = busyGitId === acc.id;
                      const confirming = confirmDeleteGitId === acc.id;
                      return (
                        <li className="flat-row" key={acc.id}>
                          <div className="flat-row-main">
                            <div className="op-head">
                              <strong>{acc.label}</strong>
                              <span className="badge">{acc.provider}</span>
                              <span className={`badge badge--${tone}`}>
                                {tone === "ok" ? <IconCheck className="icon-sm" /> : tone === "danger" ? <IconAlertCircle className="icon-sm" /> : <IconWarning className="icon-sm" />}
                                {acc.status}
                              </span>
                              {acc.is_default ? <span className="badge">default</span> : null}
                            </div>
                            <div className="op-meta">
                              <span>{acc.host}</span>
                              <span>· {acc.masked_hint}</span>
                              {acc.username ? <span>· @{acc.username}</span> : null}
                            </div>
                            {acc.repo_allowlist && acc.repo_allowlist.length > 0 ? (
                              <div className="chip-list">
                                {acc.repo_allowlist.map((pat) => (
                                  <span key={pat} className="chip">{pat}</span>
                                ))}
                              </div>
                            ) : null}
                            {acc.last_error ? (
                              <p className="field-error">Last error: {acc.last_error}</p>
                            ) : null}
                          </div>
                          <div className="row">
                            {confirming ? (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger-solid"
                                  disabled={isBusy}
                                  aria-label={`Confirm delete ${acc.label}`}
                                  onClick={() => void handleDeleteGit(acc)}
                                >
                                  {isBusy ? "Deleting..." : "Confirm Delete"}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={isBusy}
                                  onClick={() => setConfirmDeleteGitId(null)}
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={isBusy}
                                  aria-label={`Verify ${acc.label}`}
                                  onClick={() => void handleVerifyGit(acc)}
                                >
                                  <IconRefresh className="icon-sm" />
                                  {isBusy ? "Checking..." : "Verify"}
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-danger-ghost"
                                  disabled={isBusy}
                                  aria-label={`Delete ${acc.label}`}
                                  onClick={() => setConfirmDeleteGitId(acc.id)}
                                >
                                  <IconTrash className="icon-sm" />
                                  Delete
                                </button>
                              </>
                            )}
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                )}
              </section>
            </div>
          ) : null}
        </div>
      </main>
    </div>
  );
}
