import { type BrowserWindow, dialog, ipcMain, shell } from "electron";
import { callLocalAPI } from "./daemon-bridge";
import { refreshStandaloneTrayState } from "./tray";
import {
  isAllowedIPCSenderURL,
  isSafeExternalURL,
  validatePruneScope,
  validateSandboxCleanupScope,
  validateSandboxWorkspaceID,
  validateWorkdirID,
  validateWorktreeAlias,
} from "./security";

export interface IPCDependencies {
  getMainWindow: () => BrowserWindow | null;
  getActiveDevOrigin: () => string | null;
}

export function registerIPC(deps: IPCDependencies): void {
  const assertAuthorizedIPC = (ev: Electron.IpcMainInvokeEvent): void => {
    if (!isAllowedIPCSenderURL(ev.senderFrame?.url, deps.getActiveDevOrigin())) {
      throw new Error("Unauthorized IPC sender origin");
    }
  };

  const handleIPC = <Args extends unknown[]>(
    channel: string,
    handler: (ev: Electron.IpcMainInvokeEvent, ...args: Args) => unknown,
  ): void => {
    ipcMain.handle(channel, (ev, ...args) => {
      assertAuthorizedIPC(ev);
      return handler(ev, ...(args as Args));
    });
  };

  handleIPC("graft:getStatus", () => callLocalAPI("GET", "/local/v1/status"));
  handleIPC("graft:daemonUp", () => callLocalAPI("POST", "/local/v1/up"));
  handleIPC("graft:daemonDown", () => callLocalAPI("POST", "/local/v1/down"));
  handleIPC("graft:daemonReload", () => callLocalAPI("POST", "/local/v1/reload"));
  handleIPC("graft:listApprovals", () => callLocalAPI("GET", "/local/v1/approvals"));
  handleIPC("graft:decideApproval", (_ev, id: string, decision: "allow" | "deny") =>
    callLocalAPI("POST", `/local/v1/approvals/${encodeURIComponent(id)}/decide`, { decision }),
  );
  handleIPC("graft:listConfigProposals", (_ev, status?: string) => {
    const qs = new URLSearchParams();
    if (status && status.trim()) qs.set("status", status.trim());
    const query = qs.toString();
    return callLocalAPI("GET", query ? `/local/v1/proposals?${query}` : "/local/v1/proposals");
  });
  handleIPC(
    "graft:decideConfigProposal",
    (_ev, id: string, decision: "approve" | "reject", operatorToken: string) => {
      if (typeof operatorToken !== "string" || !operatorToken.trim()) {
        throw new Error("Operator bearer token is required");
      }
      return callLocalAPI(
        "POST",
        `/local/v1/proposals/${encodeURIComponent(id)}/decide`,
        { decision },
        { "X-Graft-Operator-Token": operatorToken.trim() },
      );
    },
  );
  handleIPC("graft:runNetcheck", () => callLocalAPI("GET", "/local/v1/netcheck"));
  handleIPC("graft:generateBugreport", () => callLocalAPI("POST", "/local/v1/bugreport"));
  handleIPC("graft:listIncidents", (_ev, limit?: number) => {
    const qs = new URLSearchParams();
    if (typeof limit === "number" && Number.isFinite(limit) && limit > 0) {
      qs.set("limit", String(Math.floor(limit)));
    }
    const query = qs.toString();
    return callLocalAPI("GET", `/local/v1/incidents${query ? `?${query}` : ""}`);
  });
  handleIPC("graft:restartWorker", (_ev, role?: string) => {
    const safeRole = (role ?? "core").trim().toLowerCase() || "core";
    if (safeRole !== "core" && safeRole !== "exec") {
      throw new Error(`Unsupported worker role: ${safeRole}`);
    }
    return callLocalAPI("POST", `/local/v1/workers/${encodeURIComponent(safeRole)}/restart`);
  });
  handleIPC("graft:listWorkdirs", (_ev, includeStatus?: boolean) => {
    const qs = new URLSearchParams();
    if (typeof includeStatus === "boolean") {
      qs.set("include_status", String(includeStatus));
    }
    const query = qs.toString();
    return callLocalAPI("GET", `/local/v1/workdirs${query ? `?${query}` : ""}`);
  });
  handleIPC(
    "graft:deleteWorkdir",
    (_ev, id: string, opts?: { force?: boolean; keep_branches?: boolean }) => {
      const safeID = validateWorkdirID(id);
      const qs = new URLSearchParams();
      if (opts?.force) qs.set("force", "true");
      if (opts?.keep_branches) qs.set("keep_branches", "true");
      const query = qs.toString();
      return callLocalAPI("DELETE", `/local/v1/workdirs/${encodeURIComponent(safeID)}${query ? `?${query}` : ""}`);
    },
  );
  handleIPC(
    "graft:deleteWorktree",
    (_ev, id: string, alias: string, opts?: { force?: boolean; keep_branch?: boolean }) => {
      const safeID = validateWorkdirID(id);
      const safeAlias = validateWorktreeAlias(alias);
      const qs = new URLSearchParams();
      if (opts?.force) qs.set("force", "true");
      if (opts?.keep_branch) qs.set("keep_branch", "true");
      const query = qs.toString();
      return callLocalAPI(
        "DELETE",
        `/local/v1/workdirs/${encodeURIComponent(safeID)}/worktrees/${encodeURIComponent(safeAlias)}${query ? `?${query}` : ""}`,
      );
    },
  );
  handleIPC(
    "graft:pruneWorkdirs",
    (_ev, input?: { scope?: "expired" | "merged" | "clean" | "all"; dry_run?: boolean }) => {
      const safeScope = validatePruneScope(input?.scope);
      const payload: { scope?: "expired" | "merged" | "clean" | "all"; dry_run?: boolean } = {};
      if (safeScope) payload.scope = safeScope;
      if (typeof input?.dry_run === "boolean") payload.dry_run = input.dry_run;
      return callLocalAPI("POST", "/local/v1/workdirs/prune", payload);
    },
  );
  handleIPC("graft:getStorageCapabilities", () => callLocalAPI("GET", "/local/v1/storage/capabilities"));
  handleIPC("graft:getSandboxStatus", () => callLocalAPI("GET", "/local/v1/sandbox/status"));
  handleIPC(
    "graft:listSandboxWorkspaces",
    (
      _ev,
      params?: {
        kind?: string;
        repo?: string;
        state?: string;
        include_status?: boolean;
        limit?: number;
        offset?: number;
      },
    ) => {
      const qs = new URLSearchParams();
      if (params?.kind && params.kind.trim()) qs.set("kind", params.kind.trim());
      if (params?.repo && params.repo.trim()) qs.set("repo", params.repo.trim());
      if (params?.state && params.state.trim()) qs.set("state", params.state.trim());
      if (typeof params?.include_status === "boolean") qs.set("include_status", String(params.include_status));
      if (typeof params?.limit === "number" && Number.isFinite(params.limit) && params.limit > 0) {
        qs.set("limit", String(Math.floor(params.limit)));
      }
      if (typeof params?.offset === "number" && Number.isFinite(params.offset) && params.offset >= 0) {
        qs.set("offset", String(Math.floor(params.offset)));
      }
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/sandbox/workspaces${query ? `?${query}` : ""}`);
    },
  );
  handleIPC(
    "graft:cleanupSandbox",
    (
      _ev,
      input?: {
        scope?: string;
        workspace_ids?: string[];
        repo?: string;
        older_than_hours?: number;
        check_remote_pr?: boolean;
        force?: boolean;
        keep_branches?: boolean;
        dry_run?: boolean;
      },
    ) => {
      const safeScope = validateSandboxCleanupScope(input?.scope);
      const payload: Record<string, unknown> = {};
      if (safeScope) payload.scope = safeScope;
      if (Array.isArray(input?.workspace_ids) && input.workspace_ids.length > 0) {
        payload.workspace_ids = input.workspace_ids.map((id) => validateSandboxWorkspaceID(id));
      }
      if (typeof input?.repo === "string" && input.repo.trim()) payload.repo = input.repo.trim();
      if (typeof input?.older_than_hours === "number" && Number.isFinite(input.older_than_hours) && input.older_than_hours > 0) {
        payload.older_than_hours = Math.floor(input.older_than_hours);
      }
      if (typeof input?.check_remote_pr === "boolean") payload.check_remote_pr = input.check_remote_pr;
      if (typeof input?.force === "boolean") payload.force = input.force;
      if (typeof input?.keep_branches === "boolean") payload.keep_branches = input.keep_branches;
      if (typeof input?.dry_run === "boolean") payload.dry_run = input.dry_run;
      return callLocalAPI("POST", "/local/v1/sandbox/cleanup", payload);
    },
  );
  handleIPC(
    "graft:deleteSandboxWorkspace",
    (_ev, id: string, opts?: { force?: boolean; keep_branches?: boolean; dry_run?: boolean }) => {
      const safeID = validateSandboxWorkspaceID(id);
      const qs = new URLSearchParams();
      if (opts?.force) qs.set("force", "true");
      if (opts?.keep_branches) qs.set("keep_branches", "true");
      if (opts?.dry_run) qs.set("dry_run", "true");
      const query = qs.toString();
      return callLocalAPI(
        "DELETE",
        `/local/v1/sandbox/workspaces/${encodeURIComponent(safeID)}${query ? `?${query}` : ""}`,
      );
    },
  );
  handleIPC("graft:pinSandboxWorkspace", (_ev, id: string, pinned: boolean) => {
    const safeID = validateSandboxWorkspaceID(id);
    return callLocalAPI("POST", `/local/v1/sandbox/workspaces/${encodeURIComponent(safeID)}/pin`, {
      pinned: Boolean(pinned),
    });
  });
  handleIPC("graft:extendSandboxTTL", (_ev, id: string, ttlHours: number) => {
    const safeID = validateSandboxWorkspaceID(id);
    const safeHours = Number.isFinite(ttlHours) ? Math.floor(ttlHours) : 24;
    return callLocalAPI("POST", `/local/v1/sandbox/workspaces/${encodeURIComponent(safeID)}/ttl`, {
      ttl_hours: safeHours,
    });
  });
  handleIPC("graft:getSandboxLimits", () => callLocalAPI("GET", "/local/v1/sandbox/limits"));
  handleIPC("graft:setSandboxLimits", (_ev, patch: Record<string, unknown>) =>
    callLocalAPI("PATCH", "/local/v1/sandbox/limits", patch ?? {}),
  );
  handleIPC("graft:listSandboxTrash", () => callLocalAPI("GET", "/local/v1/sandbox/trash"));
  handleIPC("graft:purgeSandboxTrash", (_ev, dryRun?: boolean) =>
    callLocalAPI("POST", "/local/v1/sandbox/trash/purge", { dry_run: Boolean(dryRun) }),
  );
  handleIPC("graft:startPairing", (_ev, input?: unknown) =>
    callLocalAPI("POST", "/local/v1/pair/start", input ?? {}),
  );
  handleIPC("graft:pairWithAuthKey", (_ev, input: unknown) =>
    callLocalAPI("POST", "/local/v1/pair/auth-key", input),
  );
  handleIPC("graft:getPairingStatus", () => callLocalAPI("GET", "/local/v1/pair/status"));
  handleIPC("graft:cancelPairing", () => callLocalAPI("POST", "/local/v1/pair/cancel"));
  handleIPC("graft:rotateToken", () => callLocalAPI("POST", "/local/v1/auth/rotate"));
  handleIPC("graft:logout", async () => {
    const res = await callLocalAPI("POST", "/local/v1/logout");
    await refreshStandaloneTrayState();
    return res;
  });
  handleIPC("graft:startTunnel", async () => {
    const res = await callLocalAPI("POST", "/local/v1/tunnel/start");
    await refreshStandaloneTrayState();
    return res;
  });
  handleIPC("graft:stopTunnel", async () => {
    const res = await callLocalAPI("POST", "/local/v1/tunnel/stop");
    await refreshStandaloneTrayState();
    return res;
  });
  handleIPC("graft:openExternalURL", async (_ev, rawURL: string) => {
    if (typeof rawURL !== "string") {
      throw new Error("Invalid URL");
    }
    const safeURL = isSafeExternalURL(rawURL);
    if (!safeURL) {
      throw new Error("Refusing to open non-HTTPS (or non-loopback HTTP) URL");
    }
    await shell.openExternal(safeURL);
    return { ok: true };
  });
  handleIPC("graft:getConfig", () => callLocalAPI("GET", "/local/v1/config"));
  handleIPC("graft:saveConfig", (_ev, cfg: unknown) => callLocalAPI("PUT", "/local/v1/config", cfg));
  handleIPC("graft:checkUpdate", () => callLocalAPI("POST", "/local/v1/update/check"));
  handleIPC("graft:applyUpdate", () => callLocalAPI("POST", "/local/v1/update/apply"));
  handleIPC("graft:checkProject", (_ev, dirPath: string) =>
    callLocalAPI("POST", "/local/v1/projects/check", { path: dirPath }),
  );
  handleIPC("graft:listGitAccounts", () => callLocalAPI("GET", "/local/v1/git-accounts"));
  handleIPC("graft:addGitAccount", (_ev, input: unknown) =>
    callLocalAPI("POST", "/local/v1/git-accounts", input),
  );
  handleIPC("graft:verifyGitAccount", (_ev, id: string) =>
    callLocalAPI("POST", `/local/v1/git-accounts/${encodeURIComponent(id)}/verify`),
  );
  handleIPC("graft:deleteGitAccount", (_ev, id: string) =>
    callLocalAPI("DELETE", `/local/v1/git-accounts/${encodeURIComponent(id)}`),
  );
  handleIPC("graft:listPlugins", () => callLocalAPI("GET", "/local/v1/plugins"));
  handleIPC("graft:addPluginPreset", (_ev, id: string, input?: { auth_mode?: string }) =>
    callLocalAPI("POST", `/local/v1/plugins/${encodeURIComponent(id)}/add`, input ?? {}),
  );
  handleIPC("graft:togglePlugin", (_ev, id: string, enabled: boolean) =>
    callLocalAPI("POST", `/local/v1/plugins/${encodeURIComponent(id)}/toggle`, { enabled }),
  );
  handleIPC("graft:loginPluginOAuth", (_ev, id: string) =>
    callLocalAPI("POST", `/local/v1/plugins/${encodeURIComponent(id)}/oauth/login`, {}),
  );
  handleIPC("graft:logoutPluginOAuth", (_ev, id: string) =>
    callLocalAPI("POST", `/local/v1/plugins/${encodeURIComponent(id)}/oauth/logout`, {}),
  );
  handleIPC("graft:removePlugin", (_ev, id: string) =>
    callLocalAPI("DELETE", `/local/v1/plugins/${encodeURIComponent(id)}`),
  );
  handleIPC(
    "graft:listOperations",
    (_ev, params?: { limit?: number; tool?: string; status?: string; session_id?: string; q?: string }) => {
      const qs = new URLSearchParams();
      if (params?.limit) qs.set("limit", String(params.limit));
      if (params?.tool) qs.set("tool", params.tool);
      if (params?.status) qs.set("status", params.status);
      if (params?.session_id) qs.set("session_id", params.session_id);
      if (params?.q) qs.set("q", params.q);
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/operations${query ? `?${query}` : ""}`);
    },
  );
  handleIPC("graft:clearOperations", () => callLocalAPI("DELETE", "/local/v1/operations"));
  handleIPC(
    "graft:listSessions",
    (_ev, params?: { limit?: number; workspace_id?: string; repo?: string; status?: string }) => {
      const qs = new URLSearchParams();
      if (params?.limit) qs.set("limit", String(params.limit));
      if (params?.workspace_id) qs.set("workspace_id", params.workspace_id);
      if (params?.repo) qs.set("repo", params.repo);
      if (params?.status) qs.set("status", params.status);
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/sessions${query ? `?${query}` : ""}`);
    },
  );
  handleIPC(
    "graft:listCommands",
    (_ev, params?: { limit?: number; session_id?: string; workspace_id?: string; status?: string; q?: string }) => {
      const qs = new URLSearchParams();
      if (params?.limit) qs.set("limit", String(params.limit));
      if (params?.session_id) qs.set("session_id", params.session_id);
      if (params?.workspace_id) qs.set("workspace_id", params.workspace_id);
      if (params?.status) qs.set("status", params.status);
      if (params?.q) qs.set("q", params.q);
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/commands${query ? `?${query}` : ""}`);
    },
  );
  handleIPC(
    "graft:listFiles",
    (_ev, params?: { limit?: number; session_id?: string; workspace_id?: string; path?: string; kind?: string }) => {
      const qs = new URLSearchParams();
      if (params?.limit) qs.set("limit", String(params.limit));
      if (params?.session_id) qs.set("session_id", params.session_id);
      if (params?.workspace_id) qs.set("workspace_id", params.workspace_id);
      if (params?.path) qs.set("path", params.path);
      if (params?.kind) qs.set("kind", params.kind);
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/files${query ? `?${query}` : ""}`);
    },
  );
  handleIPC(
    "graft:listPRs",
    (_ev, params?: { limit?: number; session_id?: string; workspace_id?: string; repo?: string; status?: string }) => {
      const qs = new URLSearchParams();
      if (params?.limit) qs.set("limit", String(params.limit));
      if (params?.session_id) qs.set("session_id", params.session_id);
      if (params?.workspace_id) qs.set("workspace_id", params.workspace_id);
      if (params?.repo) qs.set("repo", params.repo);
      if (params?.status) qs.set("status", params.status);
      const query = qs.toString();
      return callLocalAPI("GET", `/local/v1/prs${query ? `?${query}` : ""}`);
    },
  );
  handleIPC("graft:listLogs", (_ev, params?: { limit?: number; level?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.level) qs.set("level", params.level);
    if (params?.q) qs.set("q", params.q);
    const query = qs.toString();
    return callLocalAPI("GET", `/local/v1/logs${query ? `?${query}` : ""}`);
  });
  handleIPC("graft:clearLogs", () => callLocalAPI("DELETE", "/local/v1/logs"));
  handleIPC("graft:getRTCStatus", () => callLocalAPI("GET", "/local/v1/rtc/status"));
  handleIPC(
    "graft:rejectRTCViewers",
    (_ev, input?: { session_id?: string; disable_remote_view?: boolean }) =>
      callLocalAPI("POST", "/local/v1/rtc/reject", input ?? {}),
  );
  handleIPC("graft:pickDirectory", async () => {
    const opts = { properties: ["openDirectory"] as ("openDirectory")[] };
    const win = deps.getMainWindow();
    const res = win && !win.isDestroyed() ? await dialog.showOpenDialog(win, opts) : await dialog.showOpenDialog(opts);
    if (res.canceled || res.filePaths.length === 0) return null;
    return res.filePaths[0] ?? null;
  });
}
