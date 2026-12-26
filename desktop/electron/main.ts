import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, nativeTheme, shell, Tray } from "electron";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import readline from "node:readline";
import {
  isAllowedIPCSenderURL,
  isLoopbackHost,
  isSafeExternalURL,
  isValidDaemonSocketPath,
  parseLoopbackOrigin,
  resolveSafeDevServerURL,
  validatePruneScope,
  validateWorkdirID,
  validateWorktreeAlias,
} from "./security";

let agentProc: ChildProcessWithoutNullStreams | null = null;
let attachedToExternalDaemon = false;
let localBaseURL = "";
let localSocketPath = "";
let localToken = "";
let watchAbort: AbortController | null = null;
let mainWin: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
let shutdownStarted = false;
let agentRunning = false;
let daemonMode = false;
let daemonState = "stopped";
let daemonPaused = false;
let pendingApprovalCount = 0;
let standalonePaired = false;
let standaloneTunnelState = "stopped";
let standaloneTunnelRunning = false;
let trayPollTimer: NodeJS.Timeout | null = null;
let activeDevOrigin: string | null = null;

function resolveAgentBinary(): string {
  if (process.env.GRAFT_AGENT_BIN && process.env.GRAFT_AGENT_BIN.trim()) {
    return process.env.GRAFT_AGENT_BIN.trim();
  }
  const exe = process.platform === "win32" ? "graft-agent.exe" : "graft-agent";
  const bundled = path.join(app.getAppPath(), "..", "bin", exe);
  if (fs.existsSync(bundled)) {
    return bundled;
  }
  return exe;
}

function candidateDaemonInfoPaths(): string[] {
  const paths: string[] = [];
  if (process.env.GRAFT_AGENT_STATE_DIR?.trim()) {
    paths.push(path.join(process.env.GRAFT_AGENT_STATE_DIR.trim(), "daemon.json"));
  }
  if (process.env.GRAFT_AGENT_CONFIG?.trim()) {
    paths.push(path.join(path.dirname(process.env.GRAFT_AGENT_CONFIG.trim()), "state", "daemon.json"));
  }
  const home = app.getPath("home");
  if (process.platform === "win32" && process.env.APPDATA) {
    paths.push(path.join(process.env.APPDATA, "graft-agent", "state", "daemon.json"));
  } else if (process.platform === "darwin") {
    paths.push(path.join(home, "Library", "Application Support", "graft-agent", "state", "daemon.json"));
  } else {
    const xdg = process.env.XDG_CONFIG_HOME || path.join(home, ".config");
    paths.push(path.join(xdg, "graft-agent", "state", "daemon.json"));
  }
  paths.push(path.join(home, ".graft-agent", "daemon.json"));
  paths.push(path.join(home, ".graft-agent", "state", "daemon.json"));
  return Array.from(new Set(paths));
}

function httpRequestOverSocket(
  socketPath: string,
  method: string,
  route: string,
  token: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<{ status: number; text: string }> {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? JSON.stringify(body) : undefined;
    const req = http.request(
      {
        socketPath,
        path: route,
        method,
        headers: {
          Accept: "application/json",
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
          ...(payload !== undefined
            ? { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) }
            : {}),
          ...extraHeaders,
        },
        timeout: 15_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, text: Buffer.concat(chunks).toString("utf8") });
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("local socket request timed out")));
    req.on("error", reject);
    if (payload !== undefined) req.write(payload);
    req.end();
  });
}

async function tryAttachRunningDaemon(): Promise<boolean> {
  for (const infoPath of candidateDaemonInfoPaths()) {
    try {
      if (!fs.existsSync(infoPath)) continue;
      const raw = fs.readFileSync(infoPath, "utf8");
      const parsed = JSON.parse(raw) as { addr?: string; socket?: string; token?: string };
      let baseURL = "";
      let sockPath = "";
      let statusCode = 0;
      let bodyText = "";
      if (parsed.addr && parsed.token && isLoopbackHost(parsed.addr)) {
        baseURL = `http://${parsed.addr}`;
        const resp = await fetch(`${baseURL}/local/v1/status`, {
          headers: { Authorization: `Bearer ${parsed.token}`, Accept: "application/json" },
          signal: AbortSignal.timeout(1500),
        });
        statusCode = resp.status;
        bodyText = await resp.text();
      } else if (
        parsed.socket &&
        isValidDaemonSocketPath(parsed.socket, process.platform) &&
        (process.platform === "win32" || fs.existsSync(parsed.socket))
      ) {
        sockPath = parsed.socket;
        const res = await httpRequestOverSocket(sockPath, "GET", "/local/v1/status", parsed.token ?? "");
        statusCode = res.status;
        bodyText = res.text;
      } else {
        continue;
      }
      if (statusCode < 200 || statusCode >= 300) continue;
      const st = JSON.parse(bodyText) as {
        daemon?: boolean;
        state?: string;
        paused?: boolean;
        pending_approvals?: unknown[];
      };
      if (!st.daemon) continue;
      localBaseURL = baseURL;
      localSocketPath = sockPath;
      localToken = parsed.token ?? "";
      attachedToExternalDaemon = true;
      agentRunning = true;
      daemonMode = true;
      daemonState = st.state ?? "online";
      daemonPaused = Boolean(st.paused);
      pendingApprovalCount = Array.isArray(st.pending_approvals) ? st.pending_approvals.length : 0;
      updateTrayMenu();
      return true;
    } catch {
      // Stale daemon.json or unreachable daemon; continue fallback search.
    }
  }
  return false;
}

function stopWatchStream(): void {
  if (watchAbort) {
    watchAbort.abort();
    watchAbort = null;
  }
}

function handleDaemonEvent(event: string, data: unknown): void {
  if (event === "status" && data && typeof data === "object") {
    const snap = data as { state?: string; paused?: boolean; pending_approvals?: unknown[] };
    daemonMode = true;
    if (typeof snap.state === "string") daemonState = snap.state;
    if (typeof snap.paused === "boolean") daemonPaused = snap.paused;
    pendingApprovalCount = Array.isArray(snap.pending_approvals) ? snap.pending_approvals.length : 0;
    updateTrayMenu();
  } else if (event === "approval_request") {
    pendingApprovalCount += 1;
    updateTrayMenu();
    if (mainWin && !mainWin.isDestroyed()) {
      showMainWindow();
    }
  } else if (event === "approval_decided") {
    pendingApprovalCount = Math.max(0, pendingApprovalCount - 1);
    updateTrayMenu();
  }
  if (mainWin && !mainWin.isDestroyed()) {
    mainWin.webContents.send("graft:daemonEvent", { event, data });
  }
}

function startWatchStream(): void {
  stopWatchStream();
  if ((!localBaseURL && !localSocketPath) || !daemonMode) return;
  const ctrl = new AbortController();
  watchAbort = ctrl;
  void (async () => {
    const processChunk = (state: { buffer: string; curEvent: string; curData: string }, text: string) => {
      state.buffer += text;
      const lines = state.buffer.split("\n");
      state.buffer = lines.pop() ?? "";
      for (const rawLine of lines) {
        const line = rawLine.replace(/\r$/, "");
        if (line === "") {
          if (state.curEvent && state.curEvent !== "ping" && state.curData) {
            try {
              handleDaemonEvent(state.curEvent, JSON.parse(state.curData));
            } catch {
              // Ignore malformed SSE payload.
            }
          }
          state.curEvent = "";
          state.curData = "";
        } else if (line.startsWith("event:")) {
          state.curEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          state.curData += (state.curData ? "\n" : "") + line.slice(5).trim();
        }
      }
    };
    while (!ctrl.signal.aborted && (localBaseURL || localSocketPath)) {
      try {
        const state = { buffer: "", curEvent: "", curData: "" };
        if (localBaseURL) {
          const resp = await fetch(`${localBaseURL}/local/v1/watch`, {
            headers: { Authorization: `Bearer ${localToken}`, Accept: "text/event-stream" },
            signal: ctrl.signal,
          });
          if (resp.status === 501) {
            daemonMode = false;
            updateTrayMenu();
            return;
          }
          if (!resp.ok || !resp.body) {
            if (resp.status === 401 && attachedToExternalDaemon) {
              await tryAttachRunningDaemon();
            }
            break;
          }
          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          while (!ctrl.signal.aborted) {
            const { value, done } = await reader.read();
            if (done) break;
            processChunk(state, decoder.decode(value, { stream: true }));
          }
        } else if (localSocketPath) {
          await new Promise<void>((resolve, reject) => {
            const req = http.request(
              {
                socketPath: localSocketPath,
                path: "/local/v1/watch",
                method: "GET",
                headers: { Accept: "text/event-stream" },
              },
              (res) => {
                if ((res.statusCode ?? 0) !== 200) {
                  res.resume();
                  resolve();
                  return;
                }
                res.setEncoding("utf8");
                res.on("data", (chunk: string) => processChunk(state, chunk));
                res.on("end", () => resolve());
                res.on("error", reject);
              },
            );
            const onAbort = () => req.destroy();
            ctrl.signal.addEventListener("abort", onAbort, { once: true });
            req.on("close", () => ctrl.signal.removeEventListener("abort", onAbort));
            req.on("error", reject);
            req.end();
          });
        }
      } catch {
        if (ctrl.signal.aborted) return;
      }
      if (ctrl.signal.aborted) return;
      await new Promise((resolve) => setTimeout(resolve, 2000));
      if (attachedToExternalDaemon && !ctrl.signal.aborted) {
        await tryAttachRunningDaemon();
      }
    }
  })();
}

async function startLocalAPI(): Promise<void> {
  if (await tryAttachRunningDaemon()) {
    startWatchStream();
    return;
  }
  const bin = resolveAgentBinary();
  localToken = crypto.randomBytes(24).toString("hex");
  const args = ["ui-api", "--listen", "127.0.0.1:0", "--token-stdin"];
  if (process.env.GRAFT_AGENT_CONFIG && process.env.GRAFT_AGENT_CONFIG.trim()) {
    args.push("--config", process.env.GRAFT_AGENT_CONFIG.trim());
  }
  const child = spawn(bin, args, {
    stdio: ["pipe", "pipe", "pipe"],
  });
  let captureStderr = true;
  let stderrTail = "";
  child.stderr.on("data", (chunk: Buffer) => {
    if (!captureStderr) return;
    stderrTail = (stderrTail + chunk.toString("utf8")).slice(-4096);
  });
  agentProc = child;
  child.stdin.write(localToken + "\n");
  child.stdin.end();

  await new Promise<void>((resolve, reject) => {
    const rl = readline.createInterface({ input: child.stdout });
    let settled = false;
    const fail = (err: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rl.close();
      captureStderr = false;
      try {
        child.kill();
      } catch { /* ignore */ }
      if (agentProc === child) {
        agentProc = null;
      }
      reject(err);
    };
    const timer = setTimeout(() => {
      fail(new Error("Timed out waiting for graft-agent ui-api startup"));
    }, 10_000);
    rl.once("line", (line) => {
      if (settled) return;
      try {
        const parsed = JSON.parse(line) as { addr?: string };
        const origin = parsed.addr ? parseLoopbackOrigin(parsed.addr) : null;
        if (!origin) throw new Error(parsed.addr ? "invalid non-loopback ui-api addr" : "missing ui-api addr");
        settled = true;
        clearTimeout(timer);
        rl.close();
        captureStderr = false;
        stderrTail = "";
        localBaseURL = origin;
        child.stdout.resume();
        resolve();
      } catch (err) {
        fail(err instanceof Error ? err : new Error(String(err)));
      }
    });
    child.once("error", (err) => {
      fail(err);
    });
    child.once("close", (code) => {
      agentRunning = false;
      if (agentProc === child) {
        agentProc = null;
      }
      updateTrayMenu();
      if (!localBaseURL) {
        fail(new Error(`graft-agent ui-api exited early with code ${code ?? "null"}${stderrTail.trim() ? `: ${stderrTail.trim()}` : ""}`));
      }
    });
  });
  agentRunning = true;
  daemonMode = false;
  daemonState = "standalone";
  daemonPaused = false;
  pendingApprovalCount = 0;
  standalonePaired = false;
  standaloneTunnelState = "stopped";
  standaloneTunnelRunning = false;
  updateTrayMenu();
  startStandaloneTrayPoll();
}

async function callLocalAPI(
  method: string,
  route: string,
  body?: unknown,
  extraHeaders?: Record<string, string>,
): Promise<unknown> {
  if (!localBaseURL && !localSocketPath) {
    throw new Error("Local graft-agent API is not running");
  }
  let ok = false;
  let status = 0;
  let text = "";
  if (localBaseURL && localToken) {
    const resp = await fetch(`${localBaseURL}${route}`, {
      method,
      headers: {
        Authorization: `Bearer ${localToken}`,
        Accept: "application/json",
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
        ...extraHeaders,
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      signal: AbortSignal.timeout(15_000),
    });
    ok = resp.ok;
    status = resp.status;
    text = await resp.text();
  } else if (localSocketPath) {
    const res = await httpRequestOverSocket(localSocketPath, method, route, localToken, body, extraHeaders);
    ok = res.status >= 200 && res.status < 300;
    status = res.status;
    text = res.text;
  } else {
    throw new Error("Local graft-agent API is not running");
  }
  let parsed: Record<string, unknown> | null = null;
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!ok) {
        throw new Error(`HTTP ${status}: ${text.slice(0, 200)}`);
      }
      throw new Error(`Invalid JSON response (HTTP ${status})`);
    }
  }
  if (!ok) {
    throw new Error(String(parsed?.message ?? parsed?.error ?? `HTTP ${status}`));
  }
  return parsed;
}

function assertAuthorizedIPC(ev: Electron.IpcMainInvokeEvent): void {
  if (!isAllowedIPCSenderURL(ev.senderFrame?.url, activeDevOrigin)) {
    throw new Error("Unauthorized IPC sender origin");
  }
}

function handleIPC<Args extends unknown[]>(
  channel: string,
  handler: (ev: Electron.IpcMainInvokeEvent, ...args: Args) => unknown,
): void {
  ipcMain.handle(channel, (ev, ...args) => {
    assertAuthorizedIPC(ev);
    return handler(ev, ...(args as Args));
  });
}

function stopStandaloneTrayPoll(): void {
  if (trayPollTimer) {
    clearInterval(trayPollTimer);
    trayPollTimer = null;
  }
}

async function refreshStandaloneTrayState(): Promise<void> {
  if (daemonMode || !agentRunning || !localBaseURL || !localToken) return;
  try {
    const st = (await callLocalAPI("GET", "/local/v1/status")) as {
      paired?: boolean;
      tunnel_state?: string;
      tunnel_running?: boolean;
    };
    standalonePaired = Boolean(st?.paired);
    standaloneTunnelState = typeof st?.tunnel_state === "string" ? st.tunnel_state : "stopped";
    standaloneTunnelRunning = Boolean(st?.tunnel_running);
    updateTrayMenu();
  } catch {
    // Keep last known tray state during transient errors.
  }
}

function startStandaloneTrayPoll(): void {
  stopStandaloneTrayPoll();
  void refreshStandaloneTrayState();
  trayPollTimer = setInterval(() => {
    void refreshStandaloneTrayState();
  }, 5000);
}

function registerIPC(): void {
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
  handleIPC("graft:pickDirectory", async () => {
    const opts = { properties: ["openDirectory"] as ("openDirectory")[] };
    const res = mainWin && !mainWin.isDestroyed() ? await dialog.showOpenDialog(mainWin, opts) : await dialog.showOpenDialog(opts);
    if (res.canceled || res.filePaths.length === 0) return null;
    return res.filePaths[0] ?? null;
  });
}

function resolveAssetPath(filename: string): string | undefined {
  const candidate = path.join(__dirname, "..", "assets", filename);
  return fs.existsSync(candidate) ? candidate : undefined;
}

function resolveWindowIcon(): string | undefined {
  return resolveAssetPath(process.platform === "win32" ? "icon.ico" : "icon.png");
}

function resolveTrayImage(): Electron.NativeImage | undefined {
  if (process.platform === "darwin") {
    const templatePath = resolveAssetPath("tray-template.png");
    if (templatePath) {
      const img = nativeImage.createFromPath(templatePath);
      if (!img.isEmpty()) {
        img.setTemplateImage(true);
        return img;
      }
    }
  }
  const primary = process.platform === "win32" ? "icon.ico" : "tray-color.png";
  const fallback = process.platform === "win32" ? "tray-color.png" : "icon.png";
  const iconPath = resolveAssetPath(primary) ?? resolveAssetPath(fallback);
  if (!iconPath) return undefined;
  const img = nativeImage.createFromPath(iconPath);
  return img.isEmpty() ? undefined : img;
}

function showMainWindow(): void {
  if (!mainWin || mainWin.isDestroyed()) {
    void createWindow();
    return;
  }
  if (mainWin.isMinimized()) {
    mainWin.restore();
  }
  mainWin.show();
  mainWin.focus();
}

function formatStandaloneTrayState(state: string): string {
  switch (state) {
    case "stopped":
      return "Disconnected";
    case "auth_required":
      return "Auth required";
    case "quota_exceeded":
      return "Quota exceeded";
    case "error":
      return "Error";
    case "online":
      return "Online";
    case "connecting":
    case "starting":
      return "Connecting";
    default:
      return state || "Disconnected";
  }
}

function updateTrayMenu(): void {
  if (!tray) return;
  const baseLabel = !agentRunning
    ? "graft-agent · Stopped"
    : daemonMode
      ? `graft-agent · ${daemonPaused ? "Paused" : daemonState}${pendingApprovalCount > 0 ? ` (${pendingApprovalCount} approval)` : ""}`
      : !standalonePaired
        ? "graft-agent · Unpaired"
        : `graft-agent · ${formatStandaloneTrayState(standaloneTunnelState)}`;
  tray.setToolTip(baseLabel);
  const items: Electron.MenuItemConstructorOptions[] = [
    { label: baseLabel, enabled: false },
    { type: "separator" },
    { label: "Open Local Settings", click: () => showMainWindow() },
  ];
  if (daemonMode && agentRunning) {
    items.push(
      {
        label: daemonPaused ? "Resume Remote Calls" : "Pause Remote Calls",
        click: () => {
          void callLocalAPI("POST", daemonPaused ? "/local/v1/up" : "/local/v1/down").catch(() => undefined);
        },
      },
      {
        label: "Reload Config",
        click: () => {
          void callLocalAPI("POST", "/local/v1/reload").catch(() => undefined);
        },
      },
    );
  } else if (agentRunning && standalonePaired) {
    items.push({
      label: standaloneTunnelRunning ? "Disconnect Tunnel" : "Connect Tunnel",
      click: () => {
        void callLocalAPI("POST", standaloneTunnelRunning ? "/local/v1/tunnel/stop" : "/local/v1/tunnel/start")
          .then(() => refreshStandaloneTrayState())
          .catch(() => undefined);
      },
    });
  }
  items.push(
    { type: "separator" },
    {
      label: "Quit graft-agent",
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  );
  tray.setContextMenu(Menu.buildFromTemplate(items));
}

function createTray(): void {
  if (tray) return;
  const image = resolveTrayImage();
  if (!image) return;
  tray = new Tray(image);
  updateTrayMenu();
  if (process.platform !== "darwin") {
    tray.on("click", () => showMainWindow());
    tray.on("double-click", () => showMainWindow());
  }
}

async function createWindow(): Promise<void> {
  const icon = resolveWindowIcon();
  mainWin = new BrowserWindow({
    width: 1080,
    height: 740,
    minWidth: 680,
    minHeight: 520,
    ...(icon ? { icon } : {}),
    backgroundColor: nativeTheme.shouldUseDarkColors ? "#0d1117" : "#f3f5f8",
    title: "graft-agent Local Settings",
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  // Minimize to the system tray on window close while the tray icon is active.
  mainWin.on("close", (ev) => {
    if (!isQuitting && tray !== null) {
      ev.preventDefault();
      mainWin?.hide();
    }
  });
  mainWin.on("closed", () => {
    mainWin = null;
  });
  // Block navigation away from bundled local assets.
  mainWin.webContents.on("will-navigate", (ev) => ev.preventDefault());
  mainWin.webContents.setWindowOpenHandler(() => ({ action: "deny" }));

  const devURL = resolveSafeDevServerURL(process.env.VITE_DEV_SERVER_URL, app.isPackaged);
  if (devURL) {
    activeDevOrigin = new URL(devURL).origin;
    await mainWin.loadURL(devURL);
  } else {
    activeDevOrigin = null;
    await mainWin.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  }
}

async function shutdownLocalAPI(): Promise<void> {
  stopWatchStream();
  stopStandaloneTrayPoll();
  const proc = agentProc;
  const wasExternal = attachedToExternalDaemon;
  const baseURL = localBaseURL;
  const token = localToken;
  agentProc = null;
  attachedToExternalDaemon = false;
  localBaseURL = "";
  localSocketPath = "";
  localToken = "";
  agentRunning = false;
  daemonMode = false;
  daemonState = "stopped";
  daemonPaused = false;
  standalonePaired = false;
  standaloneTunnelState = "stopped";
  standaloneTunnelRunning = false;
  pendingApprovalCount = 0;
  updateTrayMenu();
  if (wasExternal || !proc || proc.killed || proc.exitCode !== null || proc.signalCode !== null) {
    return;
  }
  const exited = new Promise<void>((resolve) => {
    proc.once("exit", () => resolve());
  });
  let sigtermTimer: NodeJS.Timeout | undefined;
  let waitTimer: NodeJS.Timeout | undefined;
  try {
    if (baseURL && token) {
      try {
        await fetch(`${baseURL}/local/v1/shutdown`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
          signal: AbortSignal.timeout(1500),
        });
      } catch {
        // Fall back to SIGTERM below if shutdown RPC fails or times out.
      }
      sigtermTimer = setTimeout(() => {
        if (!proc.killed && proc.exitCode === null) proc.kill("SIGTERM");
      }, 1500);
      await Promise.race([
        exited,
        new Promise<void>((resolve) => {
          waitTimer = setTimeout(resolve, 2000);
        }),
      ]);
    }
  } finally {
    if (sigtermTimer) clearTimeout(sigtermTimer);
    if (waitTimer) clearTimeout(waitTimer);
  }
  if (!proc.killed && proc.exitCode === null && proc.signalCode === null) {
    proc.kill("SIGTERM");
  }
}

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => showMainWindow());

  app.whenReady().then(async () => {
    registerIPC();
    createTray();
    try {
      await startLocalAPI();
    } catch (err) {
      dialog.showErrorBox("graft-agent startup error", err instanceof Error ? err.message : String(err));
    }
    await createWindow();
  });

  app.on("activate", () => showMainWindow());

  app.on("before-quit", (ev) => {
    isQuitting = true;
    if (agentProc && !agentProc.killed && !shutdownStarted) {
      ev.preventDefault();
      shutdownStarted = true;
      void shutdownLocalAPI().finally(() => {
        if (tray) {
          tray.destroy();
          tray = null;
        }
        app.quit();
      });
      return;
    }
    agentRunning = false;
    if (tray) {
      tray.destroy();
      tray = null;
    }
  });

  app.on("window-all-closed", () => {
    if (isQuitting || tray === null) {
      app.quit();
    }
  });
}
