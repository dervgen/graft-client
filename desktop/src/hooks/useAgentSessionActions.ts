import { useState } from "react";
import type React from "react";
import type { AgentConfig, PairingSnapshot, PendingLocalApproval } from "../env";
import type { BannerNotice } from "../components/AppStatusBanners";
import { errorMessage, formatTS, normalizeConfigSnapshot, type AgentStatus } from "../types";

export interface UseAgentSessionActionsOptions {
  status: AgentStatus | null;
  cfg: AgentConfig | null;
  setStatus: React.Dispatch<React.SetStateAction<AgentStatus | null>>;
  setCfg: React.Dispatch<React.SetStateAction<AgentConfig | null>>;
  setSavedCfgSnapshot: React.Dispatch<React.SetStateAction<string>>;
  setCfgErrors: React.Dispatch<React.SetStateAction<Record<string, string>>>;
  setPairing: React.Dispatch<React.SetStateAction<PairingSnapshot>>;
  setPendingApprovals: React.Dispatch<React.SetStateAction<PendingLocalApproval[]>>;
  onNotice: (next: BannerNotice) => void;
  onError: (msg: string) => void;
  onReloadAll: () => Promise<void>;
  onReloadIncidents: () => Promise<void>;
}

export function useAgentSessionActions({
  status,
  cfg,
  setStatus,
  setCfg,
  setSavedCfgSnapshot,
  setCfgErrors,
  setPairing,
  setPendingApprovals,
  onNotice,
  onError,
  onReloadAll,
  onReloadIncidents,
}: UseAgentSessionActionsOptions) {
  const [daemonBusy, setDaemonBusy] = useState(false);
  const [restartingWorker, setRestartingWorker] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [approvalBusy, setApprovalBusy] = useState(false);
  const [rtcBusy, setRtcBusy] = useState(false);

  const handleStartPair = async () => {
    if (!cfg || !window.graftDesktop.startPairing) return;
    const url = cfg.console_url.trim();
    if (!url) {
      setCfgErrors((prev) => ({ ...prev, console_url: "Enter a Server URL first." }));
      return;
    }
    setAuthBusy(true);
    onError("");
    try {
      const snap = await window.graftDesktop.startPairing({
        console_url: url,
        agent_name: cfg.agent_name.trim(),
        max_mode: cfg.max_mode,
      });
      setPairing(snap);
      onNotice({ tone: "info", text: `Pairing started. Approve code ${snap.user_code ?? ""} in graft-console.` });
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handlePairAuthKey = async (authKey: string, ephemeral: boolean) => {
    if (!cfg || !window.graftDesktop.pairWithAuthKey) return;
    setAuthBusy(true);
    onError("");
    try {
      const snap = await window.graftDesktop.pairWithAuthKey({
        auth_key: authKey,
        console_url: cfg.console_url.trim(),
        agent_name: cfg.agent_name.trim(),
        max_mode: cfg.max_mode,
        ephemeral,
      });
      setPairing(snap);
      onNotice({ tone: "success", text: `Paired using pre-auth key (${snap.agent_id || "device"}).` });
      await onReloadAll();
    } catch (err) {
      onError(errorMessage(err));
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
      onError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleOpenExternal = async (url: string) => {
    if (!window.graftDesktop.openExternalURL) return;
    try {
      await window.graftDesktop.openExternalURL(url);
    } catch (err) {
      onError(errorMessage(err));
    }
  };

  const handleConnectTunnel = async () => {
    if (!window.graftDesktop.startTunnel) return;
    setAuthBusy(true);
    onError("");
    try {
      await window.graftDesktop.startTunnel();
      onNotice({ tone: "info", text: "Connecting outbound tunnel to graft-console..." });
      await onReloadAll();
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleDisconnectTunnel = async () => {
    if (!window.graftDesktop.stopTunnel) return;
    setAuthBusy(true);
    onError("");
    try {
      await window.graftDesktop.stopTunnel();
      onNotice({ tone: "info", text: "Outbound tunnel disconnected." });
      await onReloadAll();
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleRotateToken = async () => {
    if (!window.graftDesktop.rotateToken) return;
    setAuthBusy(true);
    onError("");
    try {
      const res = await window.graftDesktop.rotateToken();
      onNotice({
        tone: "success",
        text: `Token rotated for ${res.device_id || "device"}${res.expires_at ? ` (expires ${formatTS(res.expires_at)})` : ""}.`,
      });
      await onReloadAll();
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    if (!window.graftDesktop.logout) return;
    setAuthBusy(true);
    onError("");
    try {
      const res = await window.graftDesktop.logout();
      setPairing({ state: "idle" });
      onNotice({
        tone: res.remote_revoke_warning ? "warn" : "info",
        text: res.remote_revoke_warning
          ? `Signed out locally (remote revoke warning: ${res.remote_revoke_warning}).`
          : "Signed out and removed local device token.",
      });
      await onReloadAll();
    } catch (err) {
      onError(errorMessage(err));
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
    onError("");
    try {
      const snap = (await fn()) as Partial<AgentStatus>;
      setStatus((prev) => (prev ? { ...prev, ...snap, daemon: true } : prev));
      onNotice({ tone: "info", text: paused ? "Remote tool execution resumed." : "Remote tool execution paused." });
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setDaemonBusy(false);
    }
  };

  const handleReloadDaemon = async () => {
    if (!window.graftDesktop.daemonReload) return;
    setDaemonBusy(true);
    onError("");
    try {
      const res = await window.graftDesktop.daemonReload();
      setCfg(res.config);
      setSavedCfgSnapshot(normalizeConfigSnapshot(res.config));
      onNotice({ tone: "success", text: "Daemon configuration reloaded without restart." });
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setDaemonBusy(false);
    }
  };

  const handleRestartWorker = async (role: "core" | "exec") => {
    if (!window.graftDesktop?.restartWorker) return;
    setRestartingWorker(true);
    onError("");
    try {
      await window.graftDesktop.restartWorker(role);
      onNotice({ tone: "info", text: `Requested ${role} worker restart.` });
      await Promise.all([onReloadAll(), onReloadIncidents()]);
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setRestartingWorker(false);
    }
  };

  const handleRejectRTCViewers = async () => {
    if (!window.graftDesktop?.rejectRTCViewers) return;
    setRtcBusy(true);
    onError("");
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
      onNotice({
        tone: "info",
        text:
          res.disconnected > 0
            ? `Disconnected ${res.disconnected} active WebRTC viewer session(s).`
            : "No active WebRTC viewer sessions were connected.",
      });
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setRtcBusy(false);
    }
  };

  const handleDecideApproval = async (approvalId: string, decision: "allow" | "deny") => {
    if (!window.graftDesktop.decideApproval) return;
    setApprovalBusy(true);
    onError("");
    try {
      await window.graftDesktop.decideApproval(approvalId, decision);
      setPendingApprovals((prev) => prev.filter((p) => p.approval_id !== approvalId));
      onNotice({
        tone: decision === "allow" ? "success" : "info",
        text: decision === "allow" ? "Approval granted once." : "Tool call denied.",
      });
    } catch (err) {
      onError(errorMessage(err));
    } finally {
      setApprovalBusy(false);
    }
  };

  return {
    daemonBusy,
    restartingWorker,
    authBusy,
    approvalBusy,
    rtcBusy,
    handleStartPair,
    handlePairAuthKey,
    handleCancelPair,
    handleOpenExternal,
    handleConnectTunnel,
    handleDisconnectTunnel,
    handleRotateToken,
    handleLogout,
    handleToggleDaemonPause,
    handleReloadDaemon,
    handleRestartWorker,
    handleRejectRTCViewers,
    handleDecideApproval,
  };
}
