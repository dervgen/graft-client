import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type React from "react";
import type {
  AgentConfig,
  GitAccountSummary,
  PairingSnapshot,
  PendingLocalApproval,
  ProjectConfig,
} from "./env";
import { AppStatusBanners, type BannerNotice } from "./components/AppStatusBanners";
import { AppTabRouter } from "./components/AppTabRouter";
import { ApprovalPromptModal } from "./components/DaemonControls";
import { Sidebar } from "./components/Sidebar";
import { useActivityData } from "./hooks/useActivityData";
import { useAgentSessionActions } from "./hooks/useAgentSessionActions";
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
  normalizeConfigSnapshot,
  readStoredPalette,
  readStoredTheme,
  validateConfigDraft,
  type AgentStatus,
  type ColorPalette,
  type Tab,
  type ThemePreference,
} from "./types";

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
  const [pairing, setPairing] = useState<PairingSnapshot>({ state: "idle" });
  const [pendingApprovals, setPendingApprovals] = useState<PendingLocalApproval[]>([]);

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

  const actions = useAgentSessionActions({
    status,
    cfg,
    setStatus,
    setCfg,
    setSavedCfgSnapshot,
    setCfgErrors,
    setPairing,
    setPendingApprovals,
    onNotice: showNotice,
    onError: setError,
    onReloadAll: reloadQuiet,
    onReloadIncidents: wp.loadIncidents,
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
      const [st, gitRes] = await Promise.all([
        window.graftDesktop.getStatus() as Promise<AgentStatus>,
        window.graftDesktop.listGitAccounts(),
      ]);
      setStatus(st);
      setAccounts(gitRes.accounts ?? []);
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
          <AppStatusBanners
            error={error}
            notice={notice}
            status={status}
            dirtyTabs={dirtyTabs}
            cfg={cfg}
            saving={saving}
            initialLoading={initialLoading}
            bridgeMissing={bridgeMissing}
            onRetry={() => void loadAll(true)}
            onDismissError={() => setError("")}
            onDismissNotice={() => setNotice(null)}
            onDiscardChanges={discardChanges}
            onSaveConfig={(next) => void saveConfig(next)}
          />

          {!initialLoading ? (
            <AppTabRouter
              tab={tab}
              status={status}
              cfg={cfg}
              cfgErrors={cfgErrors}
              pairing={pairing}
              accounts={accounts}
              logging={logging}
              isDirty={isDirty}
              refreshing={refreshing}
              saving={saving}
              copiedKey={copiedKey}
              theme={theme}
              palette={palette}
              systemDark={systemDark}
              activity={activity}
              wp={wp}
              git={git}
              actions={actions}
              onRefreshOverview={() => void Promise.all([loadAll(false), wp.loadIncidents()])}
              onCopy={(k, v) => void handleCopy(k, v)}
              onSwitchTab={switchTab}
              onChangeCfg={setCfg}
              onClearCfgError={clearCfgError}
              onSaveConfig={(next, msg) => void saveConfig(next, msg)}
              onDiscardChanges={discardChanges}
              onAddAllowedRoot={() => void addAllowedRoot()}
              onAddProject={() => void addProject()}
              onUpdateProject={updateProject}
              onChangeTheme={setTheme}
              onChangePalette={setPalette}
            />
          ) : null}
        </div>
      </main>
      <ApprovalPromptModal
        approval={pendingApprovals[0] ?? null}
        busy={actions.approvalBusy}
        onDecide={(id, dec) => void actions.handleDecideApproval(id, dec)}
      />
    </div>
  );
}
