import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import type {
  AgentConfig,
  AgentIncident,
  CommandRunRecord,
  ConfigProposal,
  FileAccessRecord,
  GitAccountSummary,
  LocalPluginSummary,
  LogEntry,
  OperationRecord,
  PairingSnapshot,
  PendingLocalApproval,
  PluginPresetSummary,
  ProjectConfig,
  PruneWorkdirsResult,
  PullRequestRecord,
  SessionRecord,
  StorageCapabilitiesResponse,
  WorkdirSummary,
} from "./env";
import {
  BrandMark,
  IconActivity,
  IconAlertCircle,
  IconCheck,
  IconFolder,
  IconInfo,
  IconKey,
  IconMonitor,
  IconMoon,
  IconOverview,
  IconRefresh,
  IconShield,
  IconSliders,
  IconSun,
  IconTerminal,
  IconWarning,
  IconX,
} from "./icons";
import { ActivityTab } from "./components/ActivityTab";
import { ApprovalPromptModal, HealthWarningsBanner } from "./components/DaemonControls";
import { DirectoriesTab } from "./components/DirectoriesTab";
import { GitTab } from "./components/GitTab";
import { OverviewTab } from "./components/OverviewTab";
import { PluginsTab } from "./components/PluginsTab";
import { ProposalsTab } from "./components/ProposalsTab";
import { ResourcesTab } from "./components/ResourcesTab";
import { WorkdirsTab, type PruneScope } from "./components/WorkdirsTab";
import {
  DEFAULT_LOGGING,
  PALETTE_OPTIONS,
  PALETTE_STORAGE_KEY,
  TAB_TITLES,
  THEME_STORAGE_KEY,
  applyColorPalette,
  applyThemePreference,
  errorMessage,
  formatTS,
  normalizeConfigSnapshot,
  readStoredPalette,
  readStoredTheme,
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
  { id: "workdirs", label: "Workdirs", icon: <IconFolder /> },
  { id: "proposals", label: "Proposals", icon: <IconShield /> },
  { id: "plugins", label: "MCP Plugins", icon: <IconTerminal /> },
  { id: "activity", label: "Activity & Logs", icon: <IconActivity /> },
  { id: "resources", label: "Resources & Logging", icon: <IconSliders /> },
  { id: "directories", label: "Directory Access", icon: <IconFolder /> },
  { id: "git", label: "GitHub / GitLab", icon: <IconKey /> },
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
  const [daemonBusy, setDaemonBusy] = useState(false);
  const [restartingWorker, setRestartingWorker] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [pairing, setPairing] = useState<PairingSnapshot>({ state: "idle" });
  const [pendingApprovals, setPendingApprovals] = useState<PendingLocalApproval[]>([]);
  const [approvalBusy, setApprovalBusy] = useState(false);

  const [incidents, setIncidents] = useState<AgentIncident[]>([]);
  const [incidentsLoading, setIncidentsLoading] = useState(false);
  const [incidentsError, setIncidentsError] = useState("");

  const [workdirs, setWorkdirs] = useState<WorkdirSummary[]>([]);
  const [storageCaps, setStorageCaps] = useState<StorageCapabilitiesResponse | null>(null);
  const [workdirsLoading, setWorkdirsLoading] = useState(false);
  const [workdirsBusyKey, setWorkdirsBusyKey] = useState<string | null>(null);
  const [workdirsPruning, setWorkdirsPruning] = useState(false);
  const [workdirsError, setWorkdirsError] = useState("");
  const [lastPruneResult, setLastPruneResult] = useState<PruneWorkdirsResult | null>(null);

  const [proposals, setProposals] = useState<ConfigProposal[]>([]);
  const [proposalsShowAll, setProposalsShowAll] = useState(false);
  const [proposalsLoading, setProposalsLoading] = useState(false);
  const [proposalsBusyId, setProposalsBusyId] = useState<string | null>(null);
  const [proposalsError, setProposalsError] = useState("");
  const [plugins, setPlugins] = useState<LocalPluginSummary[]>([]);
  const [pluginCatalog, setPluginCatalog] = useState<PluginPresetSummary[]>([]);
  const [pluginsLoading, setPluginsLoading] = useState(false);
  const [pluginsBusyId, setPluginsBusyId] = useState<string | null>(null);
  const [pluginsError, setPluginsError] = useState("");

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

  const loadIncidents = useCallback(async () => {
    if (!window.graftDesktop?.listIncidents) return;
    setIncidentsLoading(true);
    setIncidentsError("");
    try {
      const res = await window.graftDesktop.listIncidents(30);
      setIncidents(res.incidents ?? []);
    } catch (err) {
      setIncidentsError(errorMessage(err));
    } finally {
      setIncidentsLoading(false);
    }
  }, []);

  const loadWorkdirs = useCallback(async () => {
    if (!window.graftDesktop?.listWorkdirs || !window.graftDesktop?.getStorageCapabilities) return;
    setWorkdirsLoading(true);
    setWorkdirsError("");
    try {
      const [wdRes, capRes] = await Promise.all([
        window.graftDesktop.listWorkdirs(true),
        window.graftDesktop.getStorageCapabilities(),
      ]);
      setWorkdirs(wdRes.workdirs ?? []);
      setStorageCaps(capRes);
    } catch (err) {
      setWorkdirsError(errorMessage(err));
    } finally {
      setWorkdirsLoading(false);
    }
  }, []);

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
      if (st.pairing) {
        setPairing(st.pairing);
      }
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

  const workdirsFetchedRef = useRef(false);
  useEffect(() => {
    if (!workdirsFetchedRef.current || tab === "workdirs") {
      workdirsFetchedRef.current = true;
      void loadWorkdirs();
    }
  }, [tab, loadWorkdirs]);

  const incidentsFetchedRef = useRef(false);
  useEffect(() => {
    if (!incidentsFetchedRef.current || tab === "overview") {
      incidentsFetchedRef.current = true;
      void loadIncidents();
    }
  }, [tab, loadIncidents]);

  const loadProposals = useCallback(
    async (showAllOverride?: boolean) => {
      if (!window.graftDesktop?.listConfigProposals) return;
      const includeAll = showAllOverride ?? proposalsShowAll;
      setProposalsLoading(true);
      setProposalsError("");
      try {
        const res = await window.graftDesktop.listConfigProposals(includeAll ? undefined : "pending");
        setProposals(res.proposals ?? []);
      } catch (err) {
        setProposalsError(errorMessage(err));
      } finally {
        setProposalsLoading(false);
      }
    },
    [proposalsShowAll],
  );

  const proposalsFetchedRef = useRef(false);
  useEffect(() => {
    if (!status?.paired) {
      proposalsFetchedRef.current = false;
      return;
    }
    if (!proposalsFetchedRef.current || tab === "proposals") {
      proposalsFetchedRef.current = true;
      void loadProposals();
    }
  }, [status?.paired, tab, loadProposals]);

  const loadPlugins = useCallback(async () => {
    if (!window.graftDesktop?.listPlugins) return;
    setPluginsLoading(true);
    setPluginsError("");
    try {
      const res = await window.graftDesktop.listPlugins();
      setPlugins(res.plugins ?? []);
      setPluginCatalog(res.catalog ?? []);
    } catch (err) {
      setPluginsError(errorMessage(err));
    } finally {
      setPluginsLoading(false);
    }
  }, []);

  const pluginsFetchedRef = useRef(false);
  useEffect(() => {
    if (!pluginsFetchedRef.current || tab === "plugins") {
      pluginsFetchedRef.current = true;
      void loadPlugins();
    }
  }, [tab, loadPlugins]);

  const handleDeleteWorkdir = useCallback(
    async (id: string, opts: { force: boolean; keep_branches: boolean }) => {
      if (!window.graftDesktop?.deleteWorkdir) return;
      setWorkdirsBusyKey(`wd:${id}`);
      setWorkdirsError("");
      try {
        await window.graftDesktop.deleteWorkdir(id, opts);
        showNotice({ tone: "info", text: `Deleted sandbox workdir ${id}.` });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsBusyKey(null);
      }
    },
    [loadWorkdirs, showNotice],
  );

  const handleDeleteWorktree = useCallback(
    async (workdirId: string, alias: string, opts: { force: boolean; keep_branch: boolean }) => {
      if (!window.graftDesktop?.deleteWorktree) return;
      setWorkdirsBusyKey(`wt:${workdirId}:${alias}`);
      setWorkdirsError("");
      try {
        await window.graftDesktop.deleteWorktree(workdirId, alias, opts);
        showNotice({ tone: "info", text: `Removed worktree "${alias}" from ${workdirId}.` });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsBusyKey(null);
      }
    },
    [loadWorkdirs, showNotice],
  );

  const handlePruneWorkdirs = useCallback(
    async (scope: PruneScope, dryRun: boolean) => {
      if (!window.graftDesktop?.pruneWorkdirs) return;
      setWorkdirsPruning(true);
      setWorkdirsError("");
      try {
        const res = await window.graftDesktop.pruneWorkdirs({ scope, dry_run: dryRun });
        setLastPruneResult(res);
        showNotice({
          tone: dryRun ? "info" : "success",
          text: dryRun
            ? `Prune preview (${scope}): ${(res.removed_workdirs ?? []).length} workdir(s) eligible.`
            : `Pruned (${scope}): ${(res.removed_workdirs ?? []).length} workdir(s) reclaimed.`,
        });
        await loadWorkdirs();
      } catch (err) {
        setWorkdirsError(errorMessage(err));
      } finally {
        setWorkdirsPruning(false);
      }
    },
    [loadWorkdirs, showNotice],
  );

  const handleAddPluginPreset = useCallback(
    async (id: string, authMode?: string) => {
      if (!window.graftDesktop?.addPluginPreset) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.addPluginPreset(id, authMode ? { auth_mode: authMode } : undefined);
        showNotice({ tone: "success", text: `Added MCP plugin preset "${id}" (disabled by default).` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, showNotice],
  );

  const handleTogglePlugin = useCallback(
    async (id: string, enabled: boolean) => {
      if (!window.graftDesktop?.togglePlugin) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.togglePlugin(id, enabled);
        showNotice({ tone: "success", text: `Plugin "${id}" ${enabled ? "enabled" : "disabled"}.` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, showNotice],
  );

  const handleLoginPluginOAuth = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.loginPluginOAuth) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.loginPluginOAuth(id);
        showNotice({ tone: "success", text: `OAuth 2.1 login completed for "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, showNotice],
  );

  const handleLogoutPluginOAuth = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.logoutPluginOAuth) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.logoutPluginOAuth(id);
        showNotice({ tone: "info", text: `Removed local OAuth tokens for "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, showNotice],
  );

  const handleRemovePlugin = useCallback(
    async (id: string) => {
      if (!window.graftDesktop?.removePlugin) return;
      setPluginsBusyId(id);
      setPluginsError("");
      try {
        await window.graftDesktop.removePlugin(id);
        showNotice({ tone: "info", text: `Removed MCP plugin "${id}".` });
        await loadPlugins();
      } catch (err) {
        setPluginsError(errorMessage(err));
      } finally {
        setPluginsBusyId(null);
      }
    },
    [loadPlugins, showNotice],
  );

  const handleDecideConfigProposal = useCallback(
    async (id: string, decision: "approve" | "reject", operatorToken: string) => {
      if (!window.graftDesktop?.decideConfigProposal) return;
      setProposalsBusyId(id);
      try {
        const res = await window.graftDesktop.decideConfigProposal(id, decision, operatorToken);
        showNotice({ tone: "success", text: `Proposal ${res.id} marked ${res.status}.` });
        await loadProposals();
      } finally {
        setProposalsBusyId(null);
      }
    },
    [loadProposals, showNotice],
  );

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
      const errs: string[] = [];
      if (opsR.status === "fulfilled") {
        setOperations(opsR.value.operations ?? []);
        setOpsTotal(opsR.value.total ?? 0);
        setOpsPath(opsR.value.path ?? "");
      } else {
        errs.push(`operations: ${errorMessage(opsR.reason)}`);
      }
      if (sessR.status === "fulfilled") {
        setSessions(sessR.value.sessions ?? []);
        setSessionsTotal(sessR.value.total ?? 0);
      } else {
        errs.push(`sessions: ${errorMessage(sessR.reason)}`);
      }
      if (cmdR.status === "fulfilled") {
        setCommands(cmdR.value.commands ?? []);
        setCommandsTotal(cmdR.value.total ?? 0);
      } else {
        errs.push(`commands: ${errorMessage(cmdR.reason)}`);
      }
      if (fileR.status === "fulfilled") {
        setFileAccesses(fileR.value.files ?? []);
        setFilesTotal(fileR.value.total ?? 0);
      } else {
        errs.push(`files: ${errorMessage(fileR.reason)}`);
      }
      if (prR.status === "fulfilled") {
        setPullRequests(prR.value.pull_requests ?? []);
        setPrsTotal(prR.value.total ?? 0);
      } else {
        errs.push(`prs: ${errorMessage(prR.reason)}`);
      }
      if (logsR.status === "fulfilled") {
        setLogs(logsR.value.logs ?? []);
        setLogsTotal(logsR.value.total ?? 0);
        setLogsPath(logsR.value.path ?? "");
      } else {
        errs.push(`logs: ${errorMessage(logsR.reason)}`);
      }
      setLastActivityAt(Date.now());
      if (errs.length > 0) {
        setError(errs.join("; "));
      }
    } finally {
      setLoadingActivity(false);
    }
  }, [logLevel, logQuery, opsQuery, opsStatus]);

  useEffect(() => {
    void loadAll(true);
  }, [loadAll]);

  useEffect(() => {
    if (typeof window === "undefined" || !window.graftDesktop?.onDaemonEvent) return;
    if (window.graftDesktop.listApprovals) {
      void window.graftDesktop
        .listApprovals()
        .then((res) => setPendingApprovals(res.approvals ?? []))
        .catch(() => undefined);
    }
    return window.graftDesktop.onDaemonEvent(({ event, data }) => {
      if (event === "status" && data && typeof data === "object") {
        const snap = data as Partial<AgentStatus> & { pending_approvals?: PendingLocalApproval[] };
        setStatus((prev) => (prev ? { ...prev, ...snap, daemon: true } : prev));
        if (Array.isArray(snap.pending_approvals)) {
          setPendingApprovals(snap.pending_approvals);
        }
      } else if (event === "approval_request" && data && typeof data === "object") {
        const req = data as PendingLocalApproval;
        setPendingApprovals((prev) =>
          prev.some((p) => p.approval_id === req.approval_id) ? prev : [...prev, req],
        );
      } else if (event === "approval_decided" && data && typeof data === "object") {
        const dec = data as { approval_id?: string };
        if (dec.approval_id) {
          setPendingApprovals((prev) => prev.filter((p) => p.approval_id !== dec.approval_id));
        }
      } else if (event === "config_reloaded") {
        showNotice({ tone: "info", text: "Daemon configuration reloaded." });
        void loadAll(false);
      }
    });
  }, [loadAll, showNotice]);

  useEffect(() => {
    if (pairing.state !== "pending" || !window.graftDesktop?.getPairingStatus) return;
    const timer = window.setInterval(() => {
      void window.graftDesktop
        .getPairingStatus?.()
        .then((snap) => {
          setPairing(snap);
          if (snap.state === "approved") {
            showNotice({ tone: "success", text: `Paired as ${snap.agent_name || snap.agent_id || "device"}.` });
            void loadAll(false);
          }
        })
        .catch(() => undefined);
    }, 2000);
    return () => window.clearInterval(timer);
  }, [loadAll, pairing.state, showNotice]);

  const shouldPollStandalone = Boolean(
    status &&
      !status.daemon &&
      (status.tunnel_state === "starting" ||
        status.tunnel_state === "connecting" ||
        status.tunnel_state === "online" ||
        status.external_tunnel_active),
  );

  useEffect(() => {
    if (!shouldPollStandalone) return;
    const timer = window.setInterval(() => {
      void (window.graftDesktop.getStatus() as Promise<AgentStatus>)
        .then((st) => setStatus(st))
        .catch(() => undefined);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [shouldPollStandalone]);

  const handleStartPair = async () => {
    if (!cfg || !window.graftDesktop.startPairing) return;
    const url = cfg.console_url.trim();
    if (!url) {
      setCfgErrors((prev) => ({ ...prev, console_url: "Enter a Server URL first." }));
      return;
    }
    setAuthBusy(true);
    setError("");
    try {
      const snap = await window.graftDesktop.startPairing({
        console_url: url,
        agent_name: cfg.agent_name.trim(),
        max_mode: cfg.max_mode,
      });
      setPairing(snap);
      showNotice({ tone: "info", text: `Pairing started. Approve code ${snap.user_code ?? ""} in graft-console.` });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handlePairAuthKey = async (authKey: string, ephemeral: boolean) => {
    if (!cfg || !window.graftDesktop.pairWithAuthKey) return;
    setAuthBusy(true);
    setError("");
    try {
      const snap = await window.graftDesktop.pairWithAuthKey({
        auth_key: authKey,
        console_url: cfg.console_url.trim(),
        agent_name: cfg.agent_name.trim(),
        max_mode: cfg.max_mode,
        ephemeral,
      });
      setPairing(snap);
      showNotice({ tone: "success", text: `Paired using pre-auth key (${snap.agent_id || "device"}).` });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleCancelPair = async () => {
    if (!window.graftDesktop.cancelPairing) return;
    setAuthBusy(true);
    try {
      const snap = await window.graftDesktop.cancelPairing();
      setPairing(snap);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleOpenExternal = async (url: string) => {
    if (!window.graftDesktop.openExternalURL) return;
    try {
      await window.graftDesktop.openExternalURL(url);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const handleConnectTunnel = async () => {
    if (!window.graftDesktop.startTunnel) return;
    setAuthBusy(true);
    setError("");
    try {
      await window.graftDesktop.startTunnel();
      showNotice({ tone: "info", text: "Connecting outbound tunnel to graft-console..." });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleDisconnectTunnel = async () => {
    if (!window.graftDesktop.stopTunnel) return;
    setAuthBusy(true);
    setError("");
    try {
      await window.graftDesktop.stopTunnel();
      showNotice({ tone: "info", text: "Outbound tunnel disconnected." });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleRotateToken = async () => {
    if (!window.graftDesktop.rotateToken) return;
    setAuthBusy(true);
    setError("");
    try {
      const res = await window.graftDesktop.rotateToken();
      showNotice({
        tone: "success",
        text: `Token rotated for ${res.device_id || "device"}${res.expires_at ? ` (expires ${formatTS(res.expires_at)})` : ""}.`,
      });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    if (!window.graftDesktop.logout) return;
    setAuthBusy(true);
    setError("");
    try {
      const res = await window.graftDesktop.logout();
      setPairing({ state: "idle" });
      showNotice({
        tone: res.remote_revoke_warning ? "warn" : "info",
        text: res.remote_revoke_warning
          ? `Signed out locally (remote revoke warning: ${res.remote_revoke_warning}).`
          : "Signed out and removed local device token.",
      });
      await loadAll(false);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleToggleDaemonPause = async () => {
    if (!status?.daemon) return;
    const paused = Boolean(status.paused || status.state === "paused");
    const fn = paused ? window.graftDesktop.daemonUp : window.graftDesktop.daemonDown;
    if (!fn) return;
    setDaemonBusy(true);
    setError("");
    try {
      const snap = (await fn()) as Partial<AgentStatus>;
      setStatus((prev) => (prev ? { ...prev, ...snap, daemon: true } : prev));
      showNotice({ tone: "info", text: paused ? "Remote tool execution resumed." : "Remote tool execution paused." });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setDaemonBusy(false);
    }
  };

  const handleReloadDaemon = async () => {
    if (!window.graftDesktop.daemonReload) return;
    setDaemonBusy(true);
    setError("");
    try {
      const res = await window.graftDesktop.daemonReload();
      setCfg(res.config);
      setSavedCfgSnapshot(normalizeConfigSnapshot(res.config));
      showNotice({ tone: "success", text: "Daemon configuration reloaded without restart." });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setDaemonBusy(false);
    }
  };

  const handleRestartWorker = async (role: "core" | "exec") => {
    if (!window.graftDesktop?.restartWorker) return;
    setRestartingWorker(true);
    setError("");
    try {
      await window.graftDesktop.restartWorker(role);
      showNotice({ tone: "info", text: `Requested ${role} worker restart.` });
      await Promise.all([loadAll(false), loadIncidents()]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRestartingWorker(false);
    }
  };

  const handleDecideApproval = async (approvalId: string, decision: "allow" | "deny") => {
    if (!window.graftDesktop.decideApproval) return;
    setApprovalBusy(true);
    setError("");
    try {
      await window.graftDesktop.decideApproval(approvalId, decision);
      setPendingApprovals((prev) => prev.filter((p) => p.approval_id !== approvalId));
      showNotice({
        tone: decision === "allow" ? "success" : "info",
        text: decision === "allow" ? "Approval granted once." : "Tool call denied.",
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setApprovalBusy(false);
    }
  };

  useEffect(() => {
    if (tab !== "activity") return;
    void loadActivity();
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadActivity();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadActivity, tab]);

  const handleCopy = useCallback(
    async (key: string, value: string) => {
      try {
        await navigator.clipboard.writeText(value);
        setCopiedKey(key);
        if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = window.setTimeout(() => setCopiedKey(""), 1800);
        showNotice({ tone: "info", text: `Copied ${key} to clipboard.` });
      } catch (err) {
        setError(`Could not copy to clipboard: ${errorMessage(err)}`);
      }
    },
    [showNotice],
  );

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

  const selectActivityView = (next: ActivityView) => {
    setActivityView(next);
    setConfirmClearOps(false);
    setConfirmClearLogs(false);
  };

  const switchTab = (next: Tab) => {
    setTab(next);
    setConfirmClearOps(false);
    setConfirmClearLogs(false);
    setConfirmDeleteGitId(null);
  };

  const logging = { ...DEFAULT_LOGGING, ...(cfg?.logging ?? {}) };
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
            const pendingProposalsCount = proposals.filter((p) => p.status === "pending").length;
            const badge =
              item.id === "workdirs" && workdirs.length > 0
                ? String(workdirs.length)
                : item.id === "proposals" && pendingProposalsCount > 0
                  ? String(pendingProposalsCount)
                  : item.id === "git" && accounts.length > 0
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
                className={`status-dot ${
                  status?.daemon
                    ? status.paused || status.state === "paused" || status.state === "auth_required" || status.state === "quota_exceeded"
                      ? "status-dot--warn"
                      : status.state === "online"
                        ? "status-dot--ok"
                        : "status-dot--warn"
                    : status?.paired && (status.tunnel_state === "online" || status.external_tunnel_active)
                      ? "status-dot--ok"
                      : "status-dot--warn"
                }`}
                aria-hidden="true"
              />
              <span>
                {status
                  ? status.daemon
                    ? status.paused || status.state === "paused"
                      ? "Paused"
                      : status.state === "auth_required"
                        ? "Auth required"
                        : status.state === "quota_exceeded"
                          ? "Quota exceeded"
                          : status.state === "online"
                            ? "Online"
                            : status.state || "Connecting"
                    : status.paired
                      ? status.tunnel_state === "online"
                        ? "Online"
                        : status.tunnel_state === "connecting" || status.tunnel_state === "starting"
                          ? "Connecting"
                          : status.tunnel_state === "auth_required"
                            ? "Auth required"
                            : status.tunnel_state === "quota_exceeded"
                              ? "Quota exceeded"
                              : status.tunnel_state === "error"
                                ? "Error"
                                : status.external_tunnel_active
                                  ? "CLI active"
                                  : "Disconnected"
                      : "Unpaired"
                  : bridgeMissing
                    ? "Unavailable"
                    : "Connecting"}
              </span>
            </span>
            {status?.version ? <span className="mono tabular">v{status.version}</span> : null}
          </div>

          <div className="palette-bar">
            <span className="palette-bar-label" id="sidebar-palette-label">
              Palette
            </span>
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

          <HealthWarningsBanner warnings={status?.health_warnings} />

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
              <span className="empty-icon">
                <IconAlertCircle className="icon-lg" />
              </span>
              <p className="empty-title">Desktop bridge unavailable</p>
              <p className="empty-desc">
                This UI communicates with your local <code className="inline-code nowrap">graft-agent</code> over an isolated Electron IPC bridge. Open it via the desktop app or use the CLI directly.
              </p>
              <button type="button" className="btn btn-sm" onClick={() => void loadAll(true)}>
                <IconRefresh className="icon-sm" />
                Retry connection
              </button>
            </section>
          ) : null}

          {!initialLoading && tab === "overview" && status && cfg ? (
            <OverviewTab
              status={status}
              cfg={cfg}
              cfgErrors={cfgErrors}
              pairing={pairing}
              incidents={incidents}
              incidentsLoading={incidentsLoading}
              incidentsError={incidentsError}
              daemonBusy={daemonBusy}
              restartingWorker={restartingWorker}
              authBusy={authBusy}
              refreshing={refreshing}
              saving={saving}
              copiedKey={copiedKey}
              theme={theme}
              palette={palette}
              systemDark={systemDark}
              onRefresh={() => void Promise.all([loadAll(false), loadIncidents()])}
              onRefreshIncidents={() => void loadIncidents()}
              onToggleDaemonPause={() => void handleToggleDaemonPause()}
              onReloadDaemon={() => void handleReloadDaemon()}
              onRestartWorker={(role) => void handleRestartWorker(role)}
              onCopy={(k, v) => void handleCopy(k, v)}
              onNavigateTab={(nextTab, nextActView) => {
                if (nextActView) setActivityView(nextActView);
                switchTab(nextTab);
              }}
              onStartPair={() => void handleStartPair()}
              onPairAuthKey={(key, eph) => void handlePairAuthKey(key, eph)}
              onCancelPair={() => void handleCancelPair()}
              onOpenBrowser={(u) => void handleOpenExternal(u)}
              onConnectTunnel={() => void handleConnectTunnel()}
              onDisconnectTunnel={() => void handleDisconnectTunnel()}
              onRotateToken={() => void handleRotateToken()}
              onLogout={() => void handleLogout()}
              onChangeCfg={setCfg}
              onClearCfgError={clearCfgError}
              onSaveConfig={(next, msg) => void saveConfig(next, msg)}
              onChangeTheme={setTheme}
              onChangePalette={setPalette}
            />
          ) : null}

          {!initialLoading && tab === "workdirs" ? (
            <WorkdirsTab
              workdirs={workdirs}
              storageCaps={storageCaps}
              loading={workdirsLoading}
              busyKey={workdirsBusyKey}
              pruning={workdirsPruning}
              error={workdirsError}
              lastPruneResult={lastPruneResult}
              onRefresh={() => void loadWorkdirs()}
              onDeleteWorkdir={handleDeleteWorkdir}
              onDeleteWorktree={handleDeleteWorktree}
              onPrune={handlePruneWorkdirs}
            />
          ) : null}

          {!initialLoading && tab === "activity" ? (
            <ActivityTab
              activityView={activityView}
              operations={operations}
              opsTotal={opsTotal}
              opsPath={opsPath}
              sessions={sessions}
              sessionsTotal={sessionsTotal}
              commands={commands}
              commandsTotal={commandsTotal}
              fileAccesses={fileAccesses}
              filesTotal={filesTotal}
              pullRequests={pullRequests}
              prsTotal={prsTotal}
              opsQuery={opsQuery}
              opsStatus={opsStatus}
              expandedOpId={expandedOpId}
              confirmClearOps={confirmClearOps}
              clearingOps={clearingOps}
              logs={logs}
              logsTotal={logsTotal}
              logsPath={logsPath}
              logLevel={logLevel}
              logQuery={logQuery}
              confirmClearLogs={confirmClearLogs}
              clearingLogs={clearingLogs}
              autoRefresh={autoRefresh}
              lastActivityAt={lastActivityAt}
              loadingActivity={loadingActivity}
              onChangeAutoRefresh={setAutoRefresh}
              onRefresh={() => void loadActivity()}
              onSelectActivityView={selectActivityView}
              onChangeOpsQuery={setOpsQuery}
              onChangeOpsStatus={setOpsStatus}
              onToggleExpandOp={setExpandedOpId}
              onSetConfirmClearOps={setConfirmClearOps}
              onConfirmClearOps={() => void clearOperations()}
              onChangeLogQuery={setLogQuery}
              onChangeLogLevel={setLogLevel}
              onSetConfirmClearLogs={setConfirmClearLogs}
              onConfirmClearLogs={() => void clearLogs()}
            />
          ) : null}

          {!initialLoading && tab === "resources" && cfg ? (
            <ResourcesTab
              cfg={cfg}
              logging={logging}
              cfgErrors={cfgErrors}
              isDirty={isDirty}
              saving={saving}
              onChangeCfg={setCfg}
              onClearError={clearCfgError}
              onDiscard={discardChanges}
              onSave={(next, message) => void saveConfig(next, message)}
            />
          ) : null}

          {!initialLoading && tab === "directories" && cfg ? (
            <DirectoriesTab
              cfg={cfg}
              isDirty={isDirty}
              saving={saving}
              onChangeCfg={setCfg}
              onDiscard={discardChanges}
              onSave={(next, message) => void saveConfig(next, message)}
              onAddAllowedRoot={() => void addAllowedRoot()}
              onAddProject={() => void addProject()}
              onUpdateProject={updateProject}
            />
          ) : null}

          {!initialLoading && tab === "proposals" ? (
            <ProposalsTab
              proposals={proposals}
              paired={Boolean(status?.paired)}
              showAll={proposalsShowAll}
              loading={proposalsLoading}
              busyId={proposalsBusyId}
              error={proposalsError}
              onToggleShowAll={(next) => {
                setProposalsShowAll(next);
                void loadProposals(next);
              }}
              onRefresh={() => void loadProposals()}
              onOpenBrowser={(url) => void window.graftDesktop?.openExternalURL?.(url)}
              onDecideInline={handleDecideConfigProposal}
            />
          ) : null}

          {!initialLoading && tab === "plugins" ? (
            <PluginsTab
              plugins={plugins}
              catalog={pluginCatalog}
              loading={pluginsLoading}
              busyId={pluginsBusyId}
              error={pluginsError}
              onRefresh={() => void loadPlugins()}
              onAddPreset={handleAddPluginPreset}
              onTogglePlugin={handleTogglePlugin}
              onLoginOAuth={handleLoginPluginOAuth}
              onLogoutOAuth={handleLogoutPluginOAuth}
              onRemovePlugin={handleRemovePlugin}
            />
          ) : null}

          {!initialLoading && tab === "git" ? (
            <GitTab
              accounts={accounts}
              newProvider={newProvider}
              newHost={newHost}
              newLabel={newLabel}
              newToken={newToken}
              newAllowlist={newAllowlist}
              showToken={showToken}
              gitErrors={gitErrors}
              addingGit={addingGit}
              busyGitId={busyGitId}
              confirmDeleteGitId={confirmDeleteGitId}
              hostInputRef={hostInputRef}
              tokenInputRef={tokenInputRef}
              onChangeProvider={(p) => {
                setNewProvider(p);
                setNewHost(p === "gitlab" ? "https://gitlab.com" : "https://github.com");
                setGitErrors((prev) => {
                  const n = { ...prev };
                  delete n.host;
                  return n;
                });
              }}
              onChangeHost={(host) => {
                setGitErrors((prev) => {
                  const n = { ...prev };
                  delete n.host;
                  return n;
                });
                setNewHost(host);
              }}
              onChangeLabel={setNewLabel}
              onChangeToken={(token) => {
                setGitErrors((prev) => {
                  const n = { ...prev };
                  delete n.token;
                  return n;
                });
                setNewToken(token);
              }}
              onChangeAllowlist={setNewAllowlist}
              onToggleShowToken={() => setShowToken((v) => !v)}
              onSubmitAdd={(e) => void addGitAccount(e)}
              onVerify={(acc) => void handleVerifyGit(acc)}
              onRequestDelete={setConfirmDeleteGitId}
              onConfirmDelete={(acc) => void handleDeleteGit(acc)}
            />
          ) : null}
        </div>
      </main>
      <ApprovalPromptModal
        approval={pendingApprovals[0] ?? null}
        busy={approvalBusy}
        onDecide={(id, dec) => void handleDecideApproval(id, dec)}
      />
    </div>
  );
}
