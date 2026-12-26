import { useCallback, useEffect, useState } from "react";
import type {
  CommandRunRecord,
  FileAccessRecord,
  LogEntry,
  OperationRecord,
  PullRequestRecord,
  SessionRecord,
} from "../env";
import { errorMessage, type ActivityView, type Tab } from "../types";

export interface UseActivityDataOptions {
  tab: Tab;
  onNotice: (next: { tone: "success" | "info" | "warn"; text: string }) => void;
  onError: (msg: string) => void;
  onReloadAll: () => Promise<void>;
}

export function useActivityData({ tab, onNotice, onError, onReloadAll }: UseActivityDataOptions) {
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
        onError(errs.join("; "));
      }
    } finally {
      setLoadingActivity(false);
    }
  }, [logLevel, logQuery, onError, opsQuery, opsStatus]);

  useEffect(() => {
    if (tab !== "activity") return;
    void loadActivity();
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadActivity();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadActivity, tab]);

  const clearOperations = useCallback(async () => {
    setClearingOps(true);
    onError("");
    try {
      await window.graftDesktop.clearOperations();
      setConfirmClearOps(false);
      setExpandedOpId(null);
      onNotice({ tone: "info", text: "Operation history cleared." });
      await Promise.all([loadActivity(), onReloadAll()]);
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setClearingOps(false);
    }
  }, [loadActivity, onError, onNotice, onReloadAll]);

  const clearLogs = useCallback(async () => {
    setClearingLogs(true);
    onError("");
    try {
      await window.graftDesktop.clearLogs();
      setConfirmClearLogs(false);
      onNotice({ tone: "info", text: "Agent log file cleared." });
      await Promise.all([loadActivity(), onReloadAll()]);
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setClearingLogs(false);
    }
  }, [loadActivity, onError, onNotice, onReloadAll]);

  const selectActivityView = useCallback((next: ActivityView) => {
    setActivityView(next);
    setConfirmClearOps(false);
    setConfirmClearLogs(false);
  }, []);

  const resetClearConfirms = useCallback(() => {
    setConfirmClearOps(false);
    setConfirmClearLogs(false);
  }, []);

  return {
    activityView,
    setActivityView,
    operations,
    opsTotal,
    opsPath,
    sessions,
    sessionsTotal,
    commands,
    commandsTotal,
    fileAccesses,
    filesTotal,
    pullRequests,
    prsTotal,
    opsQuery,
    setOpsQuery,
    opsStatus,
    setOpsStatus,
    expandedOpId,
    setExpandedOpId,
    confirmClearOps,
    setConfirmClearOps,
    clearingOps,
    logs,
    logsTotal,
    logsPath,
    logLevel,
    setLogLevel,
    logQuery,
    setLogQuery,
    confirmClearLogs,
    setConfirmClearLogs,
    clearingLogs,
    autoRefresh,
    setAutoRefresh,
    lastActivityAt,
    loadingActivity,
    loadActivity,
    clearOperations,
    clearLogs,
    selectActivityView,
    resetClearConfirms,
  };
}
