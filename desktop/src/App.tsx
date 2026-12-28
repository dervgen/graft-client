import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import type {
  AgentConfig,
  GitAccountSummary,
  PairingSnapshot,
  PendingLocalApproval,
  ProjectConfig,
} from "./env";
import { IconAlertCircle, IconCheck, IconInfo, IconRefresh, IconWarning, IconX } from "./icons";
import { ActivityTab } from "./components/ActivityTab";
import { ApprovalPromptModal, HealthWarningsBanner } from "./components/DaemonControls";
import { DirectoriesTab } from "./components/DirectoriesTab";
import { GitTab } from "./components/GitTab";
import { OverviewTab } from "./components/OverviewTab";
import { PluginsTab } from "./components/PluginsTab";
import { ProposalsTab } from "./components/ProposalsTab";
import { ResourcesTab } from "./components/ResourcesTab";
import { Sidebar } from "./components/Sidebar";
import { WorkdirsTab } from "./components/WorkdirsTab";
import { useActivityData } from "./hooks/useActivityData";
import { useGitAccounts } from "./hooks/useGitAccounts";
import { useWorkdirsAndPlugins } from "./hooks/useWorkdirsAndPlugins";
import {
  DEFAULT_LOGGING,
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
  type AgentStatus,
  type ColorPalette,
  type Tab,
  type ThemePreference,
} from "./types";

interface BannerNotice {
  tone: "success" | "info" | "warn";
  text: string;
}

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
  const [rtcBusy, setRtcBusy] = useState(false);

  const [bridgeMissing, setBridgeMissing] = useState(false);
  const [notice, setNotice] = useState<BannerNotice | null>(null);
  const [error, setError] = useState<string>("");
  const [cfgErrors, setCfgErrors] = useState<Record<string, string>>({});
  const [copiedKey, setCopiedKey] = useState<string>("");
  const copyTimerRef = useRef<number | null>(null);
  const noticeTimerRef = useRef<number | null>(null);

  const mainRef = useRef<HTMLElement | null>(null);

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

  const reloadQuiet = useCallback(() => loadAll(false), [loadAll]);

  const activity = useActivityData({
    tab,
    onNotice: showNotice,
    onError: setError,
    onReloadAll: reloadQuiet,
  });

  const wp = useWorkdirsAndPlugins({
    tab,
    paired: Boolean(status?.paired),
    onNotice: showNotice,
  });

  const git = useGitAccounts({
    onNotice: showNotice,
    onError: setError,
    onReloadAll: reloadQuiet,
  });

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
      await Promise.all([loadAll(false), wp.loadIncidents()]);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRestartingWorker(false);
    }
  };

  const handleRejectRTCViewers = async () => {
    if (!window.graftDesktop?.rejectRTCViewers) return;
    setRtcBusy(true);
    setError("");
    try {
      const res = await window.graftDesktop.rejectRTCViewers({});
      setStatus((prev) =>
        prev
          ? {
              ...prev,
              active_rtc_viewers: 0,
              allow_remote_view: res.allow_remote_view,
            }
          : prev,
      );
      showNotice({
        tone: "info",
        text:
          res.disconnected > 0
            ? `Disconnected ${res.disconnected} active WebRTC viewer session(s).`
            : "No active WebRTC viewer sessions were connected.",
      });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRtcBusy(false);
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

  const switchTab = (next: Tab) => {
    setTab(next);
    activity.resetClearConfirms();
    git.setConfirmDeleteGitId(null);
  };

  const logging = { ...DEFAULT_LOGGING, ...(cfg?.logging ?? {}) };
  const dirtyTabs = isDirty && (tab === "overview" || tab === "resources" || tab === "directories");
  const pendingProposalsCount = wp.proposals.filter((p) => p.status === "pending").length;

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

      <Sidebar
        tab={tab}
        theme={theme}
        palette={palette}
        systemDark={systemDark}
        status={status}
        bridgeMissing={bridgeMissing}
        isDirty={isDirty}
        workdirsCount={wp.workdirs.length}
        pendingProposalsCount={pendingProposalsCount}
        accountsCount={accounts.length}
        projectsCount={cfg?.projects?.length ?? 0}
        onSelectTab={switchTab}
        onChangePalette={setPalette}
        onChangeTheme={setTheme}
      />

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
              incidents={wp.incidents}
              incidentsLoading={wp.incidentsLoading}
              incidentsError={wp.incidentsError}
              daemonBusy={daemonBusy}
              restartingWorker={restartingWorker}
              authBusy={authBusy}
              refreshing={refreshing}
              saving={saving}
              copiedKey={copiedKey}
              theme={theme}
              palette={palette}
              systemDark={systemDark}
              onRefresh={() => void Promise.all([loadAll(false), wp.loadIncidents()])}
              onRefreshIncidents={() => void wp.loadIncidents()}
              onToggleDaemonPause={() => void handleToggleDaemonPause()}
              onReloadDaemon={() => void handleReloadDaemon()}
              onRestartWorker={(role) => void handleRestartWorker(role)}
              onCopy={(k, v) => void handleCopy(k, v)}
              onNavigateTab={(nextTab, nextActView) => {
                if (nextActView) activity.setActivityView(nextActView);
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
              onRejectRTCViewers={
                window.graftDesktop?.rejectRTCViewers ? () => void handleRejectRTCViewers() : undefined
              }
              rtcBusy={rtcBusy}
              onChangeTheme={setTheme}
              onChangePalette={setPalette}
            />
          ) : null}

          {!initialLoading && tab === "workdirs" ? (
            <WorkdirsTab
              workdirs={wp.workdirs}
              storageCaps={wp.storageCaps}
              sandboxStatus={wp.sandboxStatus}
              sandboxWorkspaces={wp.sandboxWorkspaces}
              lastSandboxCleanup={wp.lastSandboxCleanup}
              loading={wp.workdirsLoading}
              busyKey={wp.workdirsBusyKey}
              pruning={wp.workdirsPruning}
              error={wp.workdirsError}
              lastPruneResult={wp.lastPruneResult}
              onRefresh={() => void wp.loadWorkdirs()}
              onDeleteWorkdir={wp.handleDeleteWorkdir}
              onDeleteWorktree={wp.handleDeleteWorktree}
              onPrune={wp.handlePruneWorkdirs}
              onCleanupSandbox={wp.handleCleanupSandbox}
              onDeleteSandboxWorkspace={wp.handleDeleteSandboxWorkspace}
              onPinSandboxWorkspace={wp.handlePinSandboxWorkspace}
              onExtendSandboxTTL={wp.handleExtendSandboxTTL}
              onPurgeSandboxTrash={wp.handlePurgeSandboxTrash}
            />
          ) : null}

          {!initialLoading && tab === "activity" ? (
            <ActivityTab
              activityView={activity.activityView}
              operations={activity.operations}
              opsTotal={activity.opsTotal}
              opsPath={activity.opsPath}
              sessions={activity.sessions}
              sessionsTotal={activity.sessionsTotal}
              commands={activity.commands}
              commandsTotal={activity.commandsTotal}
              fileAccesses={activity.fileAccesses}
              filesTotal={activity.filesTotal}
              pullRequests={activity.pullRequests}
              prsTotal={activity.prsTotal}
              opsQuery={activity.opsQuery}
              opsStatus={activity.opsStatus}
              expandedOpId={activity.expandedOpId}
              confirmClearOps={activity.confirmClearOps}
              clearingOps={activity.clearingOps}
              logs={activity.logs}
              logsTotal={activity.logsTotal}
              logsPath={activity.logsPath}
              logLevel={activity.logLevel}
              logQuery={activity.logQuery}
              confirmClearLogs={activity.confirmClearLogs}
              clearingLogs={activity.clearingLogs}
              autoRefresh={activity.autoRefresh}
              lastActivityAt={activity.lastActivityAt}
              loadingActivity={activity.loadingActivity}
              onChangeAutoRefresh={activity.setAutoRefresh}
              onRefresh={() => void activity.loadActivity()}
              onSelectActivityView={activity.selectActivityView}
              onChangeOpsQuery={activity.setOpsQuery}
              onChangeOpsStatus={activity.setOpsStatus}
              onToggleExpandOp={activity.setExpandedOpId}
              onSetConfirmClearOps={activity.setConfirmClearOps}
              onConfirmClearOps={() => void activity.clearOperations()}
              onChangeLogQuery={activity.setLogQuery}
              onChangeLogLevel={activity.setLogLevel}
              onSetConfirmClearLogs={activity.setConfirmClearLogs}
              onConfirmClearLogs={() => void activity.clearLogs()}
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
              proposals={wp.proposals}
              paired={Boolean(status?.paired)}
              showAll={wp.proposalsShowAll}
              loading={wp.proposalsLoading}
              busyId={wp.proposalsBusyId}
              error={wp.proposalsError}
              onToggleShowAll={(next) => {
                wp.setProposalsShowAll(next);
                void wp.loadProposals(next);
              }}
              onRefresh={() => void wp.loadProposals()}
              onOpenBrowser={(url) => void window.graftDesktop?.openExternalURL?.(url)}
              onDecideInline={wp.handleDecideConfigProposal}
            />
          ) : null}

          {!initialLoading && tab === "plugins" ? (
            <PluginsTab
              plugins={wp.plugins}
              catalog={wp.pluginCatalog}
              loading={wp.pluginsLoading}
              busyId={wp.pluginsBusyId}
              error={wp.pluginsError}
              onRefresh={() => void wp.loadPlugins()}
              onAddPreset={wp.handleAddPluginPreset}
              onTogglePlugin={wp.handleTogglePlugin}
              onLoginOAuth={wp.handleLoginPluginOAuth}
              onLogoutOAuth={wp.handleLogoutPluginOAuth}
              onRemovePlugin={wp.handleRemovePlugin}
            />
          ) : null}

          {!initialLoading && tab === "git" ? (
            <GitTab
              accounts={accounts}
              newProvider={git.newProvider}
              newHost={git.newHost}
              newLabel={git.newLabel}
              newToken={git.newToken}
              newAllowlist={git.newAllowlist}
              showToken={git.showToken}
              gitErrors={git.gitErrors}
              addingGit={git.addingGit}
              busyGitId={git.busyGitId}
              confirmDeleteGitId={git.confirmDeleteGitId}
              hostInputRef={git.hostInputRef}
              tokenInputRef={git.tokenInputRef}
              onChangeProvider={git.changeProvider}
              onChangeHost={git.changeHost}
              onChangeLabel={git.setNewLabel}
              onChangeToken={git.changeToken}
              onChangeAllowlist={git.setNewAllowlist}
              onToggleShowToken={git.toggleShowToken}
              onSubmitAdd={(e) => void git.addGitAccount(e)}
              onVerify={(acc) => void git.handleVerifyGit(acc)}
              onRequestDelete={git.setConfirmDeleteGitId}
              onConfirmDelete={(acc) => void git.handleDeleteGit(acc)}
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
