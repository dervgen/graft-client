import { app } from "electron";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { isLoopbackHost, isValidDaemonSocketPath } from "./security";

export interface BridgeState {
  agentRunning: boolean;
  daemonMode: boolean;
  daemonState: string;
  daemonPaused: boolean;
  pendingApprovalCount: number;
}

export interface BridgeHooks {
  onStateChange: () => void;
  onShowWindow: () => void;
  onDaemonEvent: (event: string, data: unknown) => void;
}

let attachedToExternalDaemon = false;
let localBaseURL = "";
let localSocketPath = "";
let localToken = "";
let watchAbort: AbortController | null = null;
let agentRunning = false;
let daemonMode = false;
let daemonState = "stopped";
let daemonPaused = false;
let pendingApprovalCount = 0;
let hooks: BridgeHooks = {
  onStateChange: () => undefined,
  onShowWindow: () => undefined,
  onDaemonEvent: () => undefined,
};

export function configureDaemonBridge(nextHooks: BridgeHooks): void {
  hooks = nextHooks;
}

export function getBridgeState(): BridgeState {
  return {
    agentRunning,
    daemonMode,
    daemonState,
    daemonPaused,
    pendingApprovalCount,
  };
}

export function getConnectionSnapshot(): { baseURL: string; token: string; wasExternal: boolean } {
  return { baseURL: localBaseURL, token: localToken, wasExternal: attachedToExternalDaemon };
}

export function setStandaloneConnection(origin: string, token: string): void {
  localBaseURL = origin;
  localSocketPath = "";
  localToken = token;
  attachedToExternalDaemon = false;
  agentRunning = true;
  daemonMode = false;
  daemonState = "standalone";
  daemonPaused = false;
  pendingApprovalCount = 0;
  hooks.onStateChange();
}

export function clearConnectionState(): void {
  stopWatchStream();
  attachedToExternalDaemon = false;
  localBaseURL = "";
  localSocketPath = "";
  localToken = "";
  agentRunning = false;
  daemonMode = false;
  daemonState = "stopped";
  daemonPaused = false;
  pendingApprovalCount = 0;
  hooks.onStateChange();
}

export function markAgentStopped(): void {
  agentRunning = false;
  hooks.onStateChange();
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

export async function tryAttachRunningDaemon(): Promise<boolean> {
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
      hooks.onStateChange();
      return true;
    } catch {
      // Stale daemon.json or unreachable daemon; continue fallback search.
    }
  }
  return false;
}

export function stopWatchStream(): void {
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
    hooks.onStateChange();
  } else if (event === "approval_request") {
    pendingApprovalCount += 1;
    hooks.onStateChange();
    hooks.onShowWindow();
  } else if (event === "approval_decided") {
    pendingApprovalCount = Math.max(0, pendingApprovalCount - 1);
    hooks.onStateChange();
  }
  hooks.onDaemonEvent(event, data);
}

export function startWatchStream(): void {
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
            hooks.onStateChange();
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

export async function callLocalAPI(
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
