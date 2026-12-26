import { app, BrowserWindow, dialog, nativeTheme } from "electron";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import {
  clearConnectionState,
  configureDaemonBridge,
  getConnectionSnapshot,
  markAgentStopped,
  setStandaloneConnection,
  startWatchStream,
  tryAttachRunningDaemon,
} from "./daemon-bridge";
import { registerIPC } from "./ipc-handlers";
import { parseLoopbackOrigin, resolveSafeDevServerURL } from "./security";
import {
  createTray,
  destroyTray,
  hasTray,
  resetStandaloneTrayState,
  resolveWindowIcon,
  startStandaloneTrayPoll,
  updateTrayMenu,
} from "./tray";

let agentProc: ChildProcessWithoutNullStreams | null = null;
let mainWin: BrowserWindow | null = null;
let isQuitting = false;
let shutdownStarted = false;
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

async function startLocalAPI(): Promise<void> {
  if (await tryAttachRunningDaemon()) {
    startWatchStream();
    return;
  }
  const bin = resolveAgentBinary();
  const token = crypto.randomBytes(24).toString("hex");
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
  child.stdin.write(token + "\n");
  child.stdin.end();

  let origin = "";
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
      } catch {
        /* ignore */
      }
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
        const parsedOrigin = parsed.addr ? parseLoopbackOrigin(parsed.addr) : null;
        if (!parsedOrigin) throw new Error(parsed.addr ? "invalid non-loopback ui-api addr" : "missing ui-api addr");
        settled = true;
        clearTimeout(timer);
        rl.close();
        captureStderr = false;
        stderrTail = "";
        origin = parsedOrigin;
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
      if (agentProc === child) {
        agentProc = null;
      }
      markAgentStopped();
      if (!origin) {
        fail(new Error(`graft-agent ui-api exited early with code ${code ?? "null"}${stderrTail.trim() ? `: ${stderrTail.trim()}` : ""}`));
      }
    });
  });

  resetStandaloneTrayState();
  setStandaloneConnection(origin, token);
  startStandaloneTrayPoll();
}

async function shutdownLocalAPI(): Promise<void> {
  const proc = agentProc;
  const { baseURL, token, wasExternal } = getConnectionSnapshot();
  agentProc = null;
  resetStandaloneTrayState();
  clearConnectionState();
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
    if (!isQuitting && hasTray()) {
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

configureDaemonBridge({
  onStateChange: () => updateTrayMenu(),
  onShowWindow: () => {
    if (mainWin && !mainWin.isDestroyed()) {
      showMainWindow();
    }
  },
  onDaemonEvent: (event, data) => {
    if (mainWin && !mainWin.isDestroyed()) {
      mainWin.webContents.send("graft:daemonEvent", { event, data });
    }
  },
});

const hasSingleInstanceLock = app.requestSingleInstanceLock();
if (!hasSingleInstanceLock) {
  app.quit();
} else {
  app.on("second-instance", () => showMainWindow());

  app.whenReady().then(async () => {
    registerIPC({
      getMainWindow: () => mainWin,
      getActiveDevOrigin: () => activeDevOrigin,
    });
    createTray({
      showMainWindow,
      quitApp: () => {
        isQuitting = true;
        app.quit();
      },
    });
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
        destroyTray();
        app.quit();
      });
      return;
    }
    markAgentStopped();
    destroyTray();
  });

  app.on("window-all-closed", () => {
    if (isQuitting || !hasTray()) {
      app.quit();
    }
  });
}
