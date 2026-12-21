import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, nativeTheme, Tray } from "electron";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";

let agentProc: ChildProcessWithoutNullStreams | null = null;
let localBaseURL = "";
let localToken = "";
let mainWin: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
let shutdownStarted = false;
let agentRunning = false;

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
  const bin = resolveAgentBinary();
  localToken = crypto.randomBytes(24).toString("hex");
  const args = ["ui-api", "--listen", "127.0.0.1:0", "--token-stdin"];
  if (process.env.GRAFT_AGENT_CONFIG && process.env.GRAFT_AGENT_CONFIG.trim()) {
    args.push("--config", process.env.GRAFT_AGENT_CONFIG.trim());
  }
  const child = spawn(bin, args, {
    stdio: ["pipe", "pipe", "pipe"],
  });
  agentProc = child;
  child.stdin.write(localToken + "\n");
  child.stdin.end();

  await new Promise<void>((resolve, reject) => {
    const rl = readline.createInterface({ input: child.stdout });
    const timer = setTimeout(() => {
      rl.close();
      reject(new Error("Timed out waiting for graft-agent ui-api startup"));
    }, 10_000);
    rl.once("line", (line) => {
      clearTimeout(timer);
      rl.close();
      try {
        const parsed = JSON.parse(line) as { addr?: string };
        if (!parsed.addr) throw new Error("missing addr");
        localBaseURL = `http://${parsed.addr}`;
        resolve();
      } catch (err) {
        reject(err);
      }
    });
    child.once("error", (err) => {
      clearTimeout(timer);
      rl.close();
      reject(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      rl.close();
      agentRunning = false;
      updateTrayMenu();
      if (!localBaseURL) {
        reject(new Error(`graft-agent ui-api exited early with code ${code ?? "null"}`));
      }
    });
  });
  agentRunning = true;
  updateTrayMenu();
}

async function callLocalAPI(method: string, route: string, body?: unknown): Promise<unknown> {
  if (!localBaseURL || !localToken) {
    throw new Error("Local graft-agent API is not running");
  }
  const resp = await fetch(`${localBaseURL}${route}`, {
    method,
    headers: {
      Authorization: `Bearer ${localToken}`,
      Accept: "application/json",
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const text = await resp.text();
  const parsed = text ? (JSON.parse(text) as Record<string, unknown>) : null;
  if (!resp.ok) {
    throw new Error(String(parsed?.message ?? parsed?.error ?? `HTTP ${resp.status}`));
  }
  return parsed;
}

function registerIPC(): void {
  ipcMain.handle("graft:getStatus", () => callLocalAPI("GET", "/local/v1/status"));
  ipcMain.handle("graft:getConfig", () => callLocalAPI("GET", "/local/v1/config"));
  ipcMain.handle("graft:saveConfig", (_ev, cfg: unknown) => callLocalAPI("PUT", "/local/v1/config", cfg));
  ipcMain.handle("graft:checkProject", (_ev, dirPath: string) =>
    callLocalAPI("POST", "/local/v1/projects/check", { path: dirPath }),
  );
  ipcMain.handle("graft:listGitAccounts", () => callLocalAPI("GET", "/local/v1/git-accounts"));
  ipcMain.handle("graft:addGitAccount", (_ev, input: unknown) =>
    callLocalAPI("POST", "/local/v1/git-accounts", input),
  );
  ipcMain.handle("graft:verifyGitAccount", (_ev, id: string) =>
    callLocalAPI("POST", `/local/v1/git-accounts/${encodeURIComponent(id)}/verify`),
  );
  ipcMain.handle("graft:deleteGitAccount", (_ev, id: string) =>
    callLocalAPI("DELETE", `/local/v1/git-accounts/${encodeURIComponent(id)}`),
  );
  ipcMain.handle(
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
  ipcMain.handle("graft:clearOperations", () => callLocalAPI("DELETE", "/local/v1/operations"));
  ipcMain.handle(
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
  ipcMain.handle(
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
  ipcMain.handle(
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
  ipcMain.handle(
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
  ipcMain.handle("graft:listLogs", (_ev, params?: { limit?: number; level?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.limit) qs.set("limit", String(params.limit));
    if (params?.level) qs.set("level", params.level);
    if (params?.q) qs.set("q", params.q);
    const query = qs.toString();
    return callLocalAPI("GET", `/local/v1/logs${query ? `?${query}` : ""}`);
  });
  ipcMain.handle("graft:clearLogs", () => callLocalAPI("DELETE", "/local/v1/logs"));
  ipcMain.handle("graft:pickDirectory", async () => {
    const res = await dialog.showOpenDialog(mainWin!, { properties: ["openDirectory"] });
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

function updateTrayMenu(): void {
  if (!tray) return;
  const statusLabel = agentRunning ? "graft-agent · Running" : "graft-agent · Stopped";
  tray.setToolTip(statusLabel);
  tray.setContextMenu(
    Menu.buildFromTemplate([
      { label: statusLabel, enabled: false },
      { type: "separator" },
      { label: "Open Local Settings", click: () => showMainWindow() },
      { type: "separator" },
      {
        label: "Quit graft-agent",
        click: () => {
          isQuitting = true;
          app.quit();
        },
      },
    ]),
  );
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

  const devURL = process.env.VITE_DEV_SERVER_URL;
  if (devURL) {
    await mainWin.loadURL(devURL);
  } else {
    await mainWin.loadFile(path.join(__dirname, "..", "dist", "index.html"));
  }
}

async function shutdownLocalAPI(): Promise<void> {
  const proc = agentProc;
  const baseURL = localBaseURL;
  const token = localToken;
  agentProc = null;
  localBaseURL = "";
  localToken = "";
  agentRunning = false;
  updateTrayMenu();
  if (!proc || proc.killed || proc.exitCode !== null || proc.signalCode !== null) {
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
